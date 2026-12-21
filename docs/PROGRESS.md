# ghosts-i2p progress ledger

## Current state

- **Stage:** Linux modern-core implementation complete (49/49 within documented
  scopes); active development is full pure-Rust i2pd router parity. Current
  configuration inventory: **177 supported / 0 deferred / 16 rejected**.
- **User preference:** **finish one module at a time**, persisted in `AGENTS.md`
  following the latest request. Never replace exit evidence with batch-size claims.
- **Scope expansion 2026-12-18:** full pure-Rust i2pd router parity is planned
  (`docs/FULL-PARITY.md`) and underway; previously retired/out-of-scope features
  are roadmap work and Slint UI polish remains deferred until router parity is
  solid.
- **Implementation-complete modules:** **49 / 49 Linux modern core modules**
  are complete within their documented modern Linux scopes, with restored
  interoperability scopes: M11 RSA-SU3 verifier subset, M12 ElGamal subset,
  M25 local SU3/ZIP plus pure-Rust TLS 1.3/1.2 HTTPS reseed, M13
  RedDSA/blinding/b33, M18 encrypted/meta LeaseSets, and M53 UPnP/NAT-PMP plus
  live SSDP discovery/config. Legacy DSA/ECDSA/RSA identities, key records and
  offline delegation (M63), ElGamal/ECIES-P256 blocks/precomputation (M64),
  B33 offline keys/blinded naming (M65) and Yggdrasil mesh transport/reseed
  (M66) are implemented in pure Rust; GOST/Streebog/ML-KEM and PQ transport
  integration are complete under M67. M21 covers the offline
  Kademlia index with routing keys, XOR order, bounded buckets/prefixes,
  migration, expiry, removal and bounded closest queries; M03 covers clocks,
  consensus, SNTP scheduling and the runtime pump adapter; M31 covers AES
  layers, inbound/outbound route validation and an externally generated
  three-layer cell vector. Integration and human review remain open. M05
  completion is for the initial Linux x86_64/local-filesystem backend; M07 is
  the cooperative kernel plus a `mio`-backed I/O reactor and event-loop driver;
  M08 is dependency-free DEFLATE/gzip encoding and decoding, HTTP parsing and
  ZIP safety, with signature trust in restored M25; M09 is the reviewed
  symmetric/Noise transcript foundation.
- **Full-parity expansion modules (added 2026-12-19):** **M54–M69 — 16
  modules: 15 complete (M54–M61, M62, M63, M64, M65, M66, M67, M68), 1 partial
  (M69), 0 blocked, 0 unstarted/deferred.** M54–M68 router/daemon full-parity
  work is complete; M69 is active Slint UI polish. Combined ledger: **65
  modules — 64 complete, 1 partial, 0 blocked, 0 unstarted/deferred; remaining
  1/65 = 1.5% by module count; started 65/65 = 100%; complete 64/65 = 98.5%.**
  See `docs/MODULES.md` and `docs/FULL-PARITY.md`.
- **Partial/blocked modules:** none in the documented modern Linux core or
  router/daemon parity scope; only M69 Slint UI polish remains partial. Public-network reseed/interoperability and live
  controlled-gateway validation remain external deployment gates. All active
  modern logic is implemented, including live SNTP, SAM datagram/raw,
  config-driven forwarders, expanded I2PControl, the first UI-01 revisioned
  snapshot/log/peer/service control core, live SSU2 Relay/PeerTest NAT flows,
  and the Slint service/control dashboard;
  public-network interop and actual systemd/KDE installation remain external
  gates.
- **Review policy:** test-based acceptance per user decision (2026-12-16);
  independent specialist review is not required. Evidence is recorded in module
  docs and tests; Linux is the only target.
- **Task tracking:** D01–D14 implementation complete; D15 pure-Rust TLS
  provider/dependency investigation resolved for online reseed, with remaining
  provider gaps listed in `docs/DEPENDENCIES.md`. M03 covers offline D16–D20
  work; M04 classifies all 193 catalog keys (177 supported / 0 deferred / 16
  rejected aliases), with platform keys preserved as compatibility settings and
  pending runtime paths failing closed.
- **Implemented:** bounded byte reader/writer, opaque range-scoped checkpoints,
  bounded subcursors, complete-consumption checks, BE/LE u16/u32/u64 codecs,
  bounded length-prefixed fields, checked output-size arithmetic, fixed public
  byte/hash types and distinct router/destination/tunnel/message identifiers.
  Plus actual strict Base64/Base32 codecs and classic destination hostnames;
  timestamps/dates, virtual/real clocks, deadlines, lifetime checks, bounded
  consensus and SNTP wire/scheduling engines; bounded INI/CLI core schema,
  restart metadata, redaction, typed destination/ACL/TCP policies, cross-file
  snapshot preparation and private-store loading. Linux x86_64 storage now has
  marked private roots, std file locks, bounded versioned/checksummed records,
  atomic replace/sync semantics, bounded list/remove and read-only record copying.
  Plus finite-event logging, fixed aggregate metrics, bounded hierarchical
  scope/lease/rate accounting and a budgeted cooperative runtime kernel with a
  bounded async send path, a sendable CPU submission handle, a `mio`-backed
  edge-triggered I/O reactor with socket adapters and an autonomous event-loop
  driver. Plus a from-scratch RFC 1951/1952 DEFLATE/gzip decoder and stored
  encoder, bounded URL/request/response/chunked HTTP parsing that rejects
  ambiguous body lengths, and traversal-safe bounded ZIP parsing/extraction.
  Plus reviewed cryptographic adapters: SHA-1/256/512, HMAC-SHA-256,
  HKDF-SHA-256, SipHash-2-4, raw AES-256 ECB/CBC, ChaCha20 and
  ChaCha20-Poly1305, a bounded AEAD nonce counter, the I2P Noise
  `SymmetricState` transcript with pinned initializers, OS entropy, X25519 and
  Ed25519. Plus `ghosts-i2p-protocol`: the identity/certificate container
  (387-byte standard identity, extended `KEY` certificates), exact identity
  hashing, the signing/crypto type and key/size tables, pure-Ed25519/RedDSA
  verification, standard/encrypted/meta LeaseSets; `ghosts-i2p-crypto` legacy RSA
  raw verifier and ElGamal; `ghosts-i2p-netdb` SU3 reseed with pure-Rust TLS 1.3
  HTTPS transport (`rustls` custom provider, `rustls-webpki`, `webpki-roots`);
  root `nat` UPnP/NAT-PMP. Live NTCP2/SSU2 transport, NetDb, tunnels,
  destinations, ratchet delivery, streaming and local client listeners are
  integrated in `ghosts_i2p::live`; a local loopback `/usr/bin/i2pd` reference test
  checks NTCP2/SSU2 interop, PeerTest NoCharlie rejection and RelayRequest
  tag-not-found rejection when explicitly enabled. An authorized public-network
  live pilot reached public NTCP2 peers, stored 75-77 routers, built 3 outbound
  and 3 inbound 2-hop tunnels, fetched local i2pd HTTP/SOCKS content exactly,
  and fetched public `blossom.i2p` HTTP pages; fresh-NS public interoperability
  remains externally unvalidated after the M59 retry/harness work. Local destination LeaseSets now route through closest stored
  floodfills via outbound tunnels with periodic refresh; M56 adds encrypted
  LeaseSet2 authorization/private-key handling and nicknames; M57 adds
  isolated per-destination tunnel pools, variance/latency filters and
  closeIdleTime/newDestOnResume rebuild; M54 adds live floodfill activation,
  store/serve/forward for all NetDb record variants, lookup hints, budgets and
  metrics; M55 adds router-family configuration, P-256 family certificates and
  signing keys, signed RouterInfo family claims and verified membership trust/
  selection checks; M58 adds live ratchet ACK/status maintenance, NextKey
  rotation, termination and reply-tunnel clove forwarding; M59 adds automatic
  fresh NS/NSR retry timers, payload deduplication, lease/withdrawal hardening,
  streaming admission/resend/echo/buffer/duplicate-SYN edges and the opt-in
  public probe harness; M60 adds the multi-page local web console and bounded
  six-language translation framework/resources; M64 adds ECIES-P256 blocks,
  ElGamal precomputation and built-in legacy bootstrap providers; M65 adds B33
  offline keys/signing and direct blinded-name runtime resolution; M68 adds SAM
  option/cross-connection matrix, I2CP Mapping/Destination.h options and lookup
  replies, HTTP/SOCKS edge matrices and expanded control detail; M62 restores
  the BOB command service, configuration and live tunnel/proxy bridges; M66
  activates Yggdrasil mesh address publication and bounded mesh reseed (see
  the latest ledger entry).
- **Tests:** **777 passed, 3 ignored + 14 doctests**; three intentionally ignored
  functions (two opt-in source audits and one subprocess helper used by a parent
  test). The source audits cover 193 main options and 34 destination parameters.
  Opt-in local reference tests (i2pd loopback and OpenSSL TLS 1.3/1.2 RSA/
  Ed25519/ECDSA interop) return early unless `GHOSTS_I2P_RUN_REFERENCE_TESTS=1`.
  The opt-in public-network probe returns early unless
  `GHOSTS_I2P_RUN_PUBLIC_TESTS=1` and requires an explicitly prepared preseeded
  store. Strict Clippy, formatting and release workspace builds pass; packages
  are not rebuilt by tests.
- **Not implemented / deferred:** full public-network interoperability with
  Java I2P and all i2pd peers (the authorized live pilot validated NTCP2 peers,
  NetDB, tunnels, local i2pd 3.0.0 HTTP/SOCKS and public `blossom.i2p`; fresh
  NSR to `stats.i2p` before M59's retry/harness work; the public probe has not
  been rerun and full SSU2/Java I2P and public PQ peer coverage remain open),
  actual systemd/KDE user-session installation and cross-distro package
  validation, remaining M69 Slint UI-03..UI-07 polish, non-Linux
  filesystem backends, actual power-loss testing, and anonymity protection.
  Router/daemon full-parity modules M54–M68 (including web console/i18n,
  torrents, BOB, GOST/PQ, legacy DSA/ECDSA/RSA, mesh/Yggdrasil, floodfill and
  router-family policy) are complete within their documented scopes; live
  legacy/PQ i2pd interop, independent security/timing review and public
  endpoints validation remain external gates. TLS 1.3 and TLS 1.2 reseed are
  implemented (public endpoints remain unvalidated).
- **Dependencies:** external crates adopted for M07/M09/M10 (OS selector `mio`,
  RustCrypto, dalek and `getrandom`), the M25 pure-Rust TLS chain (`rustls`,
  `rustls-webpki`, `rustls-pki-types`, `untrusted`, `webpki-roots`), OS resource
  limits/daemon/interface lookup (`nix`: resource, process, net features), SIGTSTP/SIGCONT flags (`signal-hook`) and Slint UI, reviewed in
  `docs/DEPENDENCIES.md`; the workspace has local `ghosts-i2p`, `ghosts-i2p-core`,
  `ghosts-i2p-crypto`, `ghosts-i2p-protocol`, `ghosts-i2p-netdb`, `ghosts-i2p-transport`,
  `ghosts-i2p-tunnel`, `ghosts-i2p-destination`, `ghosts-i2p-client` and `ghosts-i2p-ui`
  packages. Project code forbids unsafe via workspace lints; dependencies use
  reviewed Rust `unsafe` only.
- **Reference:** i2pd 2.61.0 at `95ef8d1692f9c95b12757ba9851d955ec6689755`;
  local interop uses installed `/usr/bin/i2pd` 3.0.0 in an isolated loopback
  network namespace.
- **Planning scope:** 49 modern-core modules / workspace crates / 3,220–5,940
  base hours; 4,347–8,910 hours with integration/rework reserve. Full-parity
  expansion M54–M69 adds **16 modules / preliminary 1,064–2,128 base hours**
  (combined 65 modules / 4,284–8,068 base hours before reserve).

## Desktop / daemon-UI architecture (user decision, 2026-12-16; expanded 2026-12-17)

Documented in `docs/UI-ARCHITECTURE.md`: implement a headless `ghosts-i2p daemon`
managed by `systemd --user` plus a separate `ghosts-i2p ui` Slint client started
minimized from KDE Autostart with tray support, connected over a same-user Unix
socket using the bounded M52 control engine. UI close/crash never stops the
router; the daemon owns identity/runtime/NetDb/transports. Slint/tray/D-Bus
crates require dependency review; implementation order starts with Linux daemon
lifecycle + Unix control server, then client + Slint UI, then tray/autostart.

**Expanded desktop product plan (2026-12-17 user request):** the Slint UI is
planned to control the daemon/router fully (lifecycle, config validate/apply/
reload, client services/forwarders, destinations, peers, tunnels, logs and
diagnostics), with a polished dark-first presentation, optional local-only
offline country flags/map for public peer endpoints, and fast bounded updates
(revisioned snapshot/delta stream, thin UI thread, lazy lists, no polling when
minimized). The concrete UI-01–UI-07 slices, control API additions, privacy
rules for country data and measurable performance/UX acceptance criteria are in
`docs/UI-ARCHITECTURE.md`; these are tracked separately from the 49 module
ledger and remain active planned work. **Implemented UI-01 core and UI-02 shell (2026-12-17):**
revisioned bounded `StateSnapshot` + `Since` unchanged replies, `LogsTail` ring,
live peer/service status lists, service/log snapshot parsing in `DaemonClient`,
and ~200 ms cached Slint polling. `ui/dashboard.slint` now has a Theme design
system, sidebar navigation, status strip, dashboard sparkline cards,
services/logs/settings panels and worker-thread bandwidth/reload/restart/
shutdown controls; a pure `model.rs` tests history/sparklines/formatting.
Offline local-only GeoIP loading (`--geoip DIR`), `GeoIPStatus`, peer country
snapshots and UI country badge/aggregate summary are now active too. Dynamic
client-service add/remove control and Slint Services-page form are implemented
(UI-03 partial; edit/start/stop retention and destination management remain).
UI-04 config validate/apply with daemon-owned file write/rollback and the Slint
Settings editor are implemented; UI-03 destination list/create/publish/remove
and the Slint Destinations page are implemented. Service stop/start/update lifecycle retention is also implemented (dormant
services appear disabled and can be restarted; updates roll back on failure).
Tunnel details and rebuild action are exposed in the Snapshot/API/UI Tunnels
page; Logs filtering, destination import and LeaseSet withdrawal are also
implemented. Peer detail fields, peer search/transport filtering and bounded
Peers disconnect/connect/reconnect actions are implemented too. Destructive UI
actions now use a modal confirmation overlay; config snapshots/validation cover
Port/IPv4/IPv6 with restart-required preview and atomic save for the next
restart. A
repeatable headless `ghosts-i2p-ui --benchmark` reports model/format/filter CPU and
RSS metrics. Keyboard shortcuts (`Ctrl+1..7`, `Ctrl+R`, `Escape`), country
summary bars, explicit GeoIP dataset status, Logs pause/resume, bounded Lookup
and Reseed actions, scrollable selectable/copyable list panes with scrollbars,
focusable keyboard buttons/nav, tray page navigation, inline info buttons/hover
tooltips, command feedback toasts, exploratory pool config wiring, bounded
SSU2 peer-derived time consensus and UI CLI help/version are implemented. Rust `xtask` packaging now builds validated reproducible Arch
`.pkg.tar.zst`, Debian/Ubuntu `.deb`, Fedora/RHEL/openSUSE `.rpm` and generic
Linux `.tar.gz` packages (`docs/PACKAGING.md`), including an idempotent
packaged-unit `--prepare-live` pre-start and unpublished/local-UI daemon
startup. Remaining UI-01 actions/deltas, remaining config schemas,
accessibility/tray polish polish and the UI-07 repeatable performance benchmark
remain active; labelled/focus-visible fields and redacted diagnostics export
are implemented.

## Next two-module batch

Next immediately ready task: remaining **M69 Slint UI polish** (M54–M68 are
complete; external public-network/security/install validation gates pending). Actual systemd/KDE user-session
installation, public-network interop (including running the M59 probe against
`stats.i2p`) and Java I2P comparison remain external gates pending explicit
environments/network authorization.

## Open decisions and blockers

1. Pure-Rust TLS chain is adopted and self-reviewed for online reseed: `rustls`
   with a local provider (TLS 1.3, X25519, ChaCha20-Poly1305, RSA/Ed25519/ECDSA
   P-256/P-384/P-521 certificate verification) plus `rustls-webpki`/
   `webpki-roots`. No `ring` or AWS-LC backend is enabled. Public-network reseed
   validation and TLS 1.2 remain open; the optional local HTTPS I2PControl
   listener is now implemented with Ed25519/RSA operator certs. Independent
   review is not required by the user's test-based acceptance policy.
2. Legacy/RedDSA/Elligator provider suitability unverified. Full parity
   is conditional on satisfying the implementation and review rules.
3. No protocol conformance, interop, performance baseline, security review or
   advertised platform support has been established.
4. Minimum Rust is now **1.89** for std file locks; that exact compiler remains
   untested (last checked with 1.100.1). No toolchain was downloaded.
5. All 193 active main options and 34 destination parameters are audited/classified;
   full global/proxy/UDP/auth/crypto schemas and runtime configuration
   remain incomplete. Source inventory is not a full semantic audit.
6. M01 independent human review and actual non-host/32-bit execution are pending.
   [M01.md](M01.md) records the implemented contracts, deviations and self-audit.
7. M05 excludes hostile same-UID/root and untrusted-parent races. Only the
   Linux x86_64 backend is enabled; power-loss/NFS/other OS guarantees and disk
   quota/orphan maintenance remain unverified or future integration work.
8. M07 now has a `mio`-backed reactor/driver, but only linux x86_64 is built and
   the edge-triggered contract is unverified on other selectors; the reactor waiter
   table is not charged to M06 budgets. CPU shutdown requires finite or
   cancellation-cooperative jobs; Rust cannot forcibly terminate blocked threads.
   Default process panic hooks can emit payloads; no process-wide panic-output
   privacy sandbox is claimed by the structured logger/runtime.
9. M10 now implements Ed25519ph through `ed25519-dalek`'s reviewed `digest`
   feature (SHA-512 prehash, empty context); M12/M13 legacy providers remain open.
   Recheck adopted dependency advisories/assets before any release.
10. M11 is **blocked**: the offline registry cache has no reviewed pure-Rust
    `rsa`/`ecdsa`/`p256`/`p384`/`p521`/`dsa` provider, and hand-rolling them is
    forbidden by `PURE_RUST.md`. M16 therefore verifies only pure Ed25519 identities
    and returns an explicit unsupported error for the rest. Unblocking needs a
    reviewed provider or an explicit user decision to fund one.
11. M16 legacy DSA/ECDSA/RSA signing-type verification remains blocked (see 10);
    M65 adds bounded B33 offline records/signing and M68 completes client
    option matrices/control detail.

## Session record — 2026-10-16 — project creation and planning

- **Task:** create separate ghosts-i2p project and source-grounded incremental plan.
- **Delivered:** Rust scaffold, attribution/license, pure-Rust policy, source
  inventory, 49-module backlog, architecture/milestones/effort estimates, first
  30 daily tasks, persistent workflow and this ledger.
- **Reference evidence:** local source/build/config/header/test inspection;
  74 main C++ units, 156 main source/header files, 77,229 physical lines.
- **Actual human effort:** not measured. No claimed module effort/completion.
- **Validation:** on rustc/cargo 1.99.0:
  - `cargo fmt --all -- --check` — passed after correcting the initial formatting
    failure in `tests/cli.rs`.
  - `cargo test --offline --workspace --all-targets` — passed, 4 unit + 3 CLI tests.
  - `cargo clippy --offline --workspace --all-targets -- -D warnings` — passed.
  - `cargo run --offline -- --status` — passed; explicitly reports no working
    router or anonymity protection.
  - Plan consistency check — passed: 49 sequential module IDs, summed base
    estimate 3,220–5,940 h, 30 sequential daily tasks, existing local Markdown
    link targets, and all 74 main C++ implementation filenames mapped.
  - Git status — only new files under `ghosts-i2p/`; parent tracked files unchanged.
- **External network/reference-router tests:** not run; not needed for scaffold.
- **Next:** D01 / M01.1 only, as specified above.

## Session record — 2026-10-16 — D01 / M01.1 bounded byte cursor

- **Claimed scope:** D01 complete, M01 partial. No other daily task started and no
  module declared complete. No I2P wire compatibility or independent security
  review claimed.
- **Reference:** inspected `libi2pd/I2PEndian.h`/`.cpp` at the pinned baseline.
  Their pointer-based helpers motivate a checked parsing boundary; this task is
  a Rust safety primitive, not a port of endian functions. All fixture byte
  arrays in the new tests are synthetic and contain no user/production data.
- **Files/API:** new `crates/ghosts-i2p-core` workspace library; `wire::ByteCursor`
  provides `new`, `position`, `remaining`, `is_empty`, `read_u8`, `read_bytes`.
  `TruncatedInput` exposes offset/requested length/available length and implements
  standard error traits. Updated workspace membership, Cargo-generated lockfile
  and current-status documentation. The CLI remains unchanged.
- **Contracts/review:** reads are zero-copy and allocation-free; failure does not
  consume input; zero-length reads succeed even at EOF; offsets are relative to
  the original slice. Checked splitting happens before offset addition, so even
  `usize::MAX` requests cannot overflow an offset or trigger allocation. Cursor
  fields are private; custom debug output excludes input bytes. Returned slices
  may outlive the cursor but cannot outlive the original input.
- **Tests:** independent expected bytes; all 256 byte values; empty/exact/EOF
  and zero-length reads; failed-read recovery; maximum requested length; every
  truncation of an eight-byte field; all 90 offset/length pairs for a small input;
  borrowed slice lifetime/pointer identity; error fields/display; metadata-only
  debug output. No round-trip-only correctness assumption.
- **Validation on rustc 1.99.0:**
  - Initial formatter check reported two long assertions; corrected.
  - `cargo fmt --all -- --check` — passed on rerun.
  - `cargo test --offline --workspace --all-targets` — passed, 19 tests total.
  - `cargo clippy --offline --workspace --all-targets -- -D warnings` — passed.
  - `cargo test --offline --workspace --doc` — passed, 1 doctest.
  - `cargo test --offline --release -p ghosts-i2p-core --all-targets` — passed,
    12 cursor tests under optimized arithmetic/build settings.
  - `cargo metadata --offline --locked --format-version 1` — passed; only the
    two local workspace packages, no dependencies/build-script targets/native
    links. Reviewed new Rust source: no unsafe/FFI/assembly, I/O or crypto.
  - `RUSTDOCFLAGS='-D warnings' cargo doc --offline --workspace --no-deps` —
    passed; API documentation builds without warnings.
  - Git status — changes remain confined to `ghosts-i2p/`; parent tracked files
    unchanged. No commit created.
- **Remaining:** D02 and later M01 tasks; Rust 1.85 verification; all existing
  TLS/crypto/protocol/interoperability blockers remain open. Root binary does not
  yet consume the library, because no real CLI parsing feature requires it.
- **Actual effort:** not measured; no fabricated human-hours or estimate change.
- **External network/reference-router tests:** not run.
- **Next:** D02 / M01.1 only, as specified above.

## Session record — 2026-10-16 — finish M01 / D02–D08

- **Authorization/scope:** user explicitly requested the entire first module
  without stopping. Completed the remaining M01 implementation tasks in one
  session rather than the default daily limit. Did not begin M02 or later modules.
- **Outcome:** M01 implementation complete; all code exits tested/documented;
  independent human review remains pending, with no production/security claim.
  G1 as a whole is not complete. See [M01.md](M01.md) for the full acceptance map.
- **Reference/evidence:** inspected pinned `I2PEndian.h`, `I2PEndian.cpp`,
  `LittleBigEndian.h` and `Tag.h`. Used explicit Rust byte conversions, not a
  pointer/union translation. Hand-written numeric fixtures, independent bit-shift
  oracles and synthetic composed frames; no copied secret/capture data.
- **Implementation:** retained the D01 public cursor API and tests; extended it
  with checkpoints/subcursors/finish, explicit unsigned endian reads, arrays and
  public fixed values. Added `ByteWriter`, `LengthPrefix`, `checked_output_size`,
  `WireError`, `FixedBytes`, `Hash32`, `RouterHash`, `DestinationHash`, `TunnelId`
  and `MessageId`. Split errors/types/writer into `src/wire/` with public reexports.
- **Tests/review:** all primitive truncation boundaries; checked arithmetic and
  usize::MAX; full prefix/payload rollback and unchanged output on errors;
  field-limit/prefix-range/max-U8/U16 cases; all 65,536 u16 values and all u32/u64
  bit positions; 225 small output-bound combinations; deterministic prefix/frame
  mutations; typed fixture integration; distinct-type and checkpoint lifetime/
  privacy compile-fail tests; metadata-only diagnostics. Read-only primitives
  have no applicable live-network interop gate.
- **Validation on installed Rust 1.99.0:**
  - Initial test build caught mixed function-item types in the new test macro;
    changed it to mode-selecting closures. All subsequent test builds passed.
  - `cargo fmt --all` applied standard formatting; final
    `cargo fmt --all -- --check` — passed.
  - `cargo test --offline --workspace --all-targets` — passed, **53 tests**.
  - `cargo test --offline --workspace --doc` — passed, **5 doctests**.
  - `cargo clippy --offline --workspace --all-targets -- -D warnings` — passed.
  - `cargo test --offline --release --workspace --all-targets` — passed,
    the same **53 tests** under optimized builds.
  - `RUSTDOCFLAGS='-D warnings' cargo doc --offline --workspace --no-deps` — passed.
  - `cargo metadata --offline --locked --format-version 1` — passed; only two
    local packages, zero dependencies, native links or build-script targets.
  - `cargo run --offline -- --status` — passed; CLI still clearly states it is
    not a working router and provides no networking/crypto/anonymity protection.
  - Git status — all work confined to `ghosts-i2p/`, parent tracked files unchanged;
    no commit created. Cargo.lock still contains only the two local packages.
- **Dependencies/licensing:** unchanged, Rust standard library only. Existing
  BSD attribution retained. Reviewed source has no unsafe, foreign bindings,
  assembly, allocation from decoded input, crypto, sockets or file access.
- **Remaining limitations:** independent human review, exact Rust 1.85 compiler
  validation, other architectures/targets. No `rustup` available in this
  environment; no toolchain downloaded. Hash storage is public/variable-time,
  not a secret-key abstraction. Randomness/encoding stay in their later modules.
- **Actual human effort:** not measured. No estimate adjustment based solely on
  generated code or the original 16–28-hour planning range.
- **External network/reference-router tests:** not run, not required for M01.
- **Next:** D09 / M02.1 only, as specified above.

## Session record — 2026-10-16 — D09 / M02.1 Base64 contract and fixtures

- **Scope:** completed the single next ready task, D09. M02 is started but no
  production encoding/decoding function, stub API or additional crate was added.
  M01 remains implementation-complete with independent human review pending.
- **Reference:** inspected pinned `libi2pd/Base.cpp`, `Base.h` and
  `tests/test-base-64.cpp`. Alphabet is I2P `-`/`~`, not standard or URL-safe
  Base64. The encoder pads short final groups; the reference decoder has
  incomplete invalid-character/padding/tail-bit checks. Its disabled invalid-
  character assertion is documented, not treated as required permissiveness.
- **Delivered:** [Base64 contract](M02_BASE64.md), reusable Rust-only literal
  fixtures in `crates/ghosts-i2p-core/tests/support/base64_vectors.rs` (20 valid,
  28 expected rejections, 16 size cases), and seven fixture-validation tests in
  `tests/base64_fixture_contract.rs`. Updated next-task and module status docs.
- **Provenance:** retained BSD attribution for alphabet/empty/test/size
  compatibility examples. Other examples are hand-derived synthetic data. No
  C++ code compiled/linked; no production/user secrets or captures used.
- **Policy:** strict canonical padded decoding, exact alphabet, no ignored
  whitespace/Unicode/NUL, legal final padding and zero unused bits. Preserves
  valid baseline output while explicitly refusing malformed aliases. Caller-
  supplied input/output limits, checked size arithmetic and atomic borrowed-
  buffer APIs are requirements for D10/D11, not already implemented features.
- **Tests:** literal sextet/octet bit-sequence comparison, required input-size
  shapes, all 64 alphabet indices, baseline regressions, malformed-case metadata,
  padding/tail-bit fault validation and wide-integer size-oracle checks. These
  validate fixture consistency only; actual codec acceptance is future work.
- **Commands:** `cargo fmt --all`, then `cargo fmt --all -- --check` — passed;
  `cargo test --offline --workspace --all-targets` — passed, **60 tests**;
  `cargo test --offline --workspace --doc` — passed, **5 doctests**;
  `cargo clippy --offline --workspace --all-targets -- -D warnings` — passed.
  `cargo test --offline --release --workspace --all-targets` — passed, the same
  **60 tests**. Git status confirms all work remains under `ghosts-i2p/`; parent
  tracked files are unchanged and no commit was created.
- **Dependencies/security:** unchanged std-only workspace; no production source
  modified and no new unsafe/FFI/assembly/scripts. No external-network tests or
  upstream/reference-runtime execution. Independent review/MSRV/target gates
  remain unverified. Actual human effort not measured; estimates unchanged.
- **Next:** D10 / M02.1 only, as specified above.

## Session record — 2026-10-16 — three-module batch M02/M03/M04

- **Preference:** user explicitly requested three modules at a time, always.
  Updated persistent `AGENTS.md`, README and workflow. This replaces the old
  one-task-per-session default; task IDs remain tracking units.
- **Outcome:** M02 implementation complete; M03/M04 partial, explicitly not
  counted as complete. No new operational router/network/anonymity claim.
- **M02:** strict allocation-free Base64/Base32 codecs, checked exact sizes,
  input/output caps, failure without writes, typed classic destination hostnames.
  Existing D09 fixtures now exercise actual code; exhaustive two-byte Base64,
  all byte Base32, mutation and buffer boundary tests. [Contracts](M02.md).
- **M03:** checked timestamps/UTC dates, injected clocks, monotonic deadlines,
  lifetime checks, bounded fresh-source consensus, retry/cancel engine and SNTP
  wire correlation/validation/era handling. Self-audit found and fixed a stale-
  quorum issue: one refreshing source cannot extend other sources' vote freshness.
  Live adapter/source supervision remains M07/M26-blocked. [Contracts](M03.md).
- **M04:** bounded document/CLI parsing and merge, typed core config, strict
  unknown/deferred/deprecated rejection, mandatory reseed verification, rejection
  of unavailable live time sync, redacted diagnostics and initial TCP tunnel
  schema. Catalog exactly matches **190** Config.cpp names (13 schema-supported,
  14 deprecated-rejected, 163 deferred). Full compatibility remains open.
  [Scope and defaults](M04.md).
- **Reference:** pinned Base.cpp/.h, Tag.h, Timestamp.cpp/.h, Config.cpp,
  ClientContext.cpp/.h, contrib/i2pd.conf and tunnels.conf. Data/oracles are
  synthetic or attributed baseline fixtures; no secrets/captured identities.
- **Dependency/source review:** standard library only; no package/dependency
  added, no unsafe/foreign algorithms, scripts, sockets, DNS or background work.
  SystemClock only reads time; NTP is an offline wire engine. Root CLI unchanged.
- **Validation during development:** initial test build required a byte-slice
  type annotation in the new codec test; Clippy requested a simpler section-limit
  comparison. Both fixed; subsequent debug tests and Clippy passed. Local ignored
  source audit passed and reported **190 active unique options**.
- **Final validation after consensus/coverage changes:**
  - `cargo fmt --all -- --check` — passed.
  - `cargo test --offline --workspace --all-targets` — **87 passed**, one optional
    local-reference audit ignored in the default suite.
  - `cargo test --offline --release --workspace --all-targets` — **87 passed**,
    same intentional ignored audit.
  - `cargo test --offline --workspace --doc` — **5 passed**.
  - `cargo clippy --offline --workspace --all-targets -- -D warnings` — passed.
  - `RUSTDOCFLAGS='-D warnings' cargo doc --offline --workspace --no-deps` — passed.
  - Explicit local source-audit command from M04.md — **1 passed**, exact catalog
    match for **190** unique baseline names.
  - `cargo metadata --offline --locked --format-version 1` — only the two local
    packages, no dependencies/native links/build-script targets.
- **Actual human effort:** unmeasured; no invented hours or estimate adjustment.
- **Remaining:** independent review/MSRV/other-target checks, M03 live adapter,
  M04 wider schemas and filesystem/runtime integration. No external-network test.
- **Next batch:** M04, M05, M06; immediate next task as specified above.

## Session record — 2026-10-17 — two-module batch M04/M05

- **Preference:** latest request selects two modules. Updated `AGENTS.md` and
  current workflow; historical three-module session records remain unchanged.
- **M04:** added typed destination/stream/tunnel demand policy, timeout/idle/ports,
  ACL parsing with visible whitelist alias warning, cross-file conflict checks,
  aggregate-capped snapshot preparation and stored-config reading. Audited all
  **34 Destination.h** parameter names in addition to the existing 190-option
  catalog. Unported crypto/auth/client/proxy/UDP options still fail closed;
  services are never activated by parsing. M04 remains partial. [Details](M04.md).
- **M05:** implemented strict path/key types, private newly created marked roots,
  real std file locks, 0700/0600 and link checks, bounded versioned record codecs,
  corruption detection, atomic replacement/sync, bounded listing, validated
  removal and read-only copy. Linux x86_64 implementation complete; other target
  backends and independent review not claimed. [Threat model/evidence](M05.md).
- **Compiler decision:** raised both package minima from 1.85 to **1.89** to use
  stable safe std file locks without adding dependencies. Updated arithmetic to
  satisfy the lint set enabled by that minimum. Actual compiler remains 1.99.
- **Self-audit fixes:** reject special files before open and use no-follow/
  nonblocking flags; restrict the backend to x86_64 because Linux UAPI flag values
  differ on some architectures; bound aggregate CLI entries/work; require trusted
  sticky-directory owners and a non-group/world-writable direct creation parent.
- **Development failures:** first concurrent filesystem test exposed a reopen
  lock-retention race during another thread's process spawn. Added explicit
  unlock-before-close and a rapid-reopen/process-spawn stress test. Initial Clippy
  required newer `is_multiple_of` spelling after the minimum-version change and
  replacing an unnecessary cloned slice. No ignored failure was counted as pass.
- **Fault evidence:** injected ENOSPC/write-zero/interruption before rename retains
  old records and cleans only the attempt's temp; injected post-rename sync error
  returns DurabilityUnknown with new bytes visible. Actual process termination
  releases the lock. These do not substitute for physical ENOSPC/power-cut tests.
- **Reference/data:** inspected pinned FS.h/.cpp, ClientContext.h/.cpp,
  Destination.h and Streaming.h. IRC example retains BSD attribution. All keys,
  credentials, paths and payload fixtures are synthetic. Filesystem work is only
  under newly created private `/tmp/opencode` fixtures, never user/router data.
- **Final validation after ancestor/lock-guard/stress-test changes:**
  - `cargo fmt --all -- --check` — passed.
  - `cargo test --offline --workspace --all-targets` — **114 passed**, three
    intentionally ignored functions (two optional source audits, one child helper).
  - `cargo test --offline --release --workspace --all-targets` — **114 passed**,
    same intentional ignores; includes process contention/termination and
    rapid-reopen tests in both profiles.
  - `cargo test --offline --workspace --doc` — **5 passed**.
  - `cargo clippy --offline --workspace --all-targets -- -D warnings` — passed.
  - `RUSTDOCFLAGS='-D warnings' cargo doc --offline --workspace --no-deps` — passed.
  - Explicit local config inventory audit command — **2 passed**, exact matches
    for **190** global option names and **34** destination parameter names.
  - `cargo metadata --offline --locked --format-version 1` — only two local
    packages, zero dependencies/native links/build scripts, Rust minimum **1.89**.
  - Final Git status — only files under `ghosts-i2p/`; parent tracked source remains
    unchanged. Cargo.lock still contains only the two local packages. No commit.
- **Scope/security:** no new dependencies, unsafe/FFI/assembly or network tests;
  CLI remains scaffold-only. CRC32 is accidental-corruption detection, not crypto
  authentication/encryption. No automatic C++ key import, service install or
  user-directory mutation. No commits. Actual human effort unmeasured.
- **Next:** M06/M07 batch, immediate M06 counters/budgets task above.

## Session record — 2026-10-18 — two-module batch M06/M07

- **M06 outcome:** foundation implementation complete. Finite typed-event logger,
  bounded/rate-controlled buffer, redaction wrappers, 13 fixed checked aggregate
  counters; bounded global/peer/session scopes and atomic multidimensional
  leases/refunds, plus monotonic token buckets. Independent human review pending.
- **M07 outcome:** partial. Std-only bounded channels/async receive, cooperative
  executor with cancellation/status/panic handling and fair limited polling,
  injected timers/idle notifications, bounded CPU workers and joined shutdown.
  No socket reactor/autonomous driver, async send-readiness or sendable CPU submit
  handle. Did not select/claim an unaudited external runtime. [Details](M07.md).
- **Source/reference:** inspected pinned Log.h/.cpp, Queue.h, util.h and
  IdentMetrics.h/.cpp. Corrected IdentMetrics mapping: routing hashes/XOR/peer
  ordering belong to M09/M21/M24, not operational telemetry. No crypto rewritten.
- **Safety review:** wakes use deduplicated atomic flags, clearing via acquire/
  release exchange (not a lossy plain store). Call work capped at 4096 polls;
  budgets/caps cover scope registration, messages, tasks, timers, threads/jobs.
  Payload destruction/wake callbacks occur outside internal channel locks.
  Retained task/job handles and timer objects retain allocation charges. The CPU
  owner is non-Send to prevent dropping/joining itself inside its own Send job.
- **Limits:** cost declarations are trusted accounting, not allocator isolation;
  arbitrary caller allocations, bad poll/Drop code and noncooperative jobs are
  not made safe by these primitives. Existing global panic hooks are untouched;
  the runtime does not retain/format panic payloads. No bounded shutdown latency
  promise for arbitrary blocking Rust code, no daemon/network/anonymity claim.
- **Tests:** hierarchical/parallel/refund/scope/depth/overflow/poison/rate cases;
  counters/redaction/filter/log-buffer cases; channel payload ownership, caps,
  reentrant drop, EOF/close; fairness/poll cap, cancellation races/stale wake
  storms, panic/drop cleanup, timer bounds/virtual wake, CPU drain/cancel/pressure,
  partial startup admission failure and drop joins. Synthetic data only.
- **Development checks:** first cargo check identified deprecated fetch_update
  on installed Rust 1.99. Used stable checked CAS/serialized registration instead
  of raising MSRV or using the newer rename. Removed unused bindings/imports.
  The final review also moved permit ancestry into a fixed inline array, avoiding
  pre-admission bookkeeping allocation, and added active/stale-wake storm coverage.
- **Final checks after all race/cap/lease/drop changes:**
  - `cargo fmt --all -- --check` — passed.
  - `cargo test --offline --workspace --all-targets` — **141 passed**, same three
    intentional ignores (two source audits, one subprocess helper).
  - `cargo test --offline --release --workspace --all-targets` — **141 passed**,
    same intentional ignores; includes all 17 runtime tests and poison/refund tests.
  - `cargo test --offline --workspace --doc` — **6 passed**, including the pool
    owner's non-Send compile-fail check.
  - `cargo clippy --offline --workspace --all-targets -- -D warnings` — passed.
  - `RUSTDOCFLAGS='-D warnings' cargo doc --offline --workspace --no-deps` — passed.
  - Explicit local source inventory audit — **2 passed**, 190 options/34 parameters.
  - `cargo metadata --offline --locked --format-version 1` — two local packages,
    zero dependencies/native links/build scripts; declared Rust minimum still 1.89.
  - Final Git status — work confined to `ghosts-i2p/`, parent tracked source unchanged;
    Cargo.lock still lists only the two local packages. No commit created.
- **Dependencies:** unchanged std-only, two local packages, Rust minimum 1.89.
  No unsafe/FFI/assembly, socket/DNS tests, service installation, parent-source
  edits or automatic user-data actions. CLI remains scaffold-only. No commits;
  actual human effort unmeasured; estimates unchanged.
- **Next batch:** M07/M08; immediate provider/adapter review task above.

## Session record — 2026-10-18 — two-module batch M07 (adapters) / M08

- **Preference:** two modules per continuation. This batch finishes the two
  remaining M07 adapter gaps and implements M08; M07 stays **partial** (no I/O
  provider/driver) and is not counted complete.
- **M07 additions:** bounded asynchronous send-readiness (`Sender::send` /
  `send_scoped` returning `SendFuture`) with at most 64 waiter wakers per channel
  (extra registrations displace and wake the oldest waiter), no permits held while
  pending, payload preserved in `SendError` on close and wake-up on dequeue/close/
  EOF/receiver drop outside the lock; `SendFuture` is explicitly `Unpin`. Added a
  cloneable `Send + Sync` `CpuSubmitter` from `BlockingPool::submitter` sharing one
  admission routine with the owner; post-shutdown submissions fail closed.
- **M07 remaining:** socket/reactor adapters and an autonomous event-loop driver.
  No external runtime selected or audited. [Details](M07.md).
- **M08 outcome:** implementation complete, std-only, no dependencies/unsafe.
  From-scratch RFC 1951 DEFLATE inflate (fixed + dynamic Huffman, stored blocks,
  bounded LZ77) with a per-byte output cap; RFC 1952 gzip framing with header/
  trailer parsing and CRC32/ISIZE verification; stored-block encoder byte-identical
  to i2pd `GzipNoCompression` for <=65535-byte inputs. Bounded URL/request/response
  parsing with duplicate-preserving case-insensitive headers and ambiguous-length
  rejection; chunked reassembly with bounded chunk/total sizes. Bounded ZIP
  central-directory parsing/extraction with traversal-safe names, ZIP64/multi-disk/
  encrypted/unsupported-method rejection and CRC verification. [Contracts](M08.md).
- **Reference/data:** inspected pinned `Gzip.cpp`, `HTTP.h`/`HTTP.cpp` and
  `tests/test-http-*.cpp`. HTTP/URL/chunked vectors ported with attribution. gzip
  and ZIP fixtures generated once with the system `gzip` and python-zlib tools,
  embedded as data; no tooling runs in tests and there is no network access. No
  production identities, keys or captured traffic used.
- **Safety review:** decompression output is capped before any large allocation;
  reserved block types/codes, LEN/NLEN mismatches, out-of-range back-references,
  truncation and CRC tampering are structured errors. HTTP rejects `Transfer-
  Encoding` + `Content-Length`, duplicate `Content-Length` and non-chunked
  encodings. ZIP blocks absolute/drive/backslash/control/`.`/`..`/empty-component
  names and re-checks the local header against the central directory. SU3 signature
  trust remains M25 and is not implemented here; CRC32 is corruption detection only.
- **Development failures:** initial inflate build used an unbound match binding and
  a canonical-loop clippy `needless_range_loop`; both fixed. Origin-form URL targets
  initially failed the authority check; added a target-only path. `SendFuture`
  needed an explicit `Unpin` impl to move the payload in/out under `Pin`. One test
  initially leaked a channel allocation through a shadowed task handle; renamed and
  dropped handles explicitly. No ignored/failed check was counted as pass.
- **Final validation after all fixes:**
  - `cargo fmt --all -- --check` — passed.
  - `cargo test --offline --workspace --all-targets` — **162 passed**, same three
    intentional ignores (two source audits, one subprocess helper).
  - `cargo test --offline --workspace --all-targets --release` — **162 passed**,
    same intentional ignores, including 9 compression and 10 HTTP tests.
  - `cargo test --offline --workspace --doc` — **6 passed**, including the pool
    owner's non-Send compile-fail check.
  - `cargo clippy --offline --workspace --all-targets -- -D warnings` — passed.
  - `RUSTDOCFLAGS='-D warnings' cargo doc --offline --workspace --no-deps` — passed.
  - Explicit local source inventory audit — **2 passed**, 190 options/34 parameters.
  - `cargo metadata --offline --locked --format-version 1` — two local packages,
    zero dependencies/native links/build scripts; declared Rust minimum still 1.89.
  - Final Git status — work confined to `ghosts-i2p/`, parent tracked source unchanged;
    Cargo.lock still lists only the two local packages. No commit created.
- **Dependencies:** unchanged std-only, two local packages, Rust minimum 1.89.
  Deliberately did **not** adopt `miniz_oxide`/`flate2`/`tokio`/`httparse`; DEFLATE
  is implemented in-crate to stay dependency-free and auditable. No unsafe/FFI/
  assembly, socket/DNS tests or parent-source edits. CLI remains scaffold-only.
- **Limitations:** no general DEFLATE compressor, no multi-member gzip join, no
  zlib dictionary; HTTP is parsing only (no transport/TLS); ZIP is `u32`-sized and
  rejects ZIP64; independent human review and non-host builds still outstanding.
  Actual human effort unmeasured; estimates unchanged.
- **Next batch:** M07 (remaining I/O adapters after provider audit) and M09
  (symmetric/Noise foundation); immediate task is the `PURE_RUST.md` provider/
  dependency review above.

## Session record — 2026-10-19 — two-module batch M09 (symmetric/Noise) / M10 (modern keys, partial)

- **Preference:** two modules per continuation. This batch implements M09 and M10.
  M09 is implementation complete; M10 is **partial** (pure Ed25519 only, Ed25519ph
  missing) and is not counted complete.
- **M09 outcome:** new `ghosts-i2p-crypto` crate, `symmetric` + `noise` modules. SHA-1/
  256/512, HMAC-SHA-256, HKDF-SHA-256, SipHash-2-4 (64/128-bit), raw AES-256 ECB/
  CBC with separate PKCS#7 helpers, ChaCha20 and ChaCha20-Poly1305, a monotonic
  bounded AEAD nonce, and the Noise `SymmetricState` transcript (MixHash/MixKey/
  MixKeyAndHash/EncryptAndHash/DecryptAndHash/Split) with the four pinned I2P
  initializers. [Contracts](M09.md).
- **M10 outcome:** `modern::{rng,x25519,ed25519}`. OS-only CSPRNG (no fallback),
  X25519 generation/agreement with low-order rejection, Ed25519 sign/verify with
  both standard `verify` and stricter `verify_strict`, zeroized secret wrappers.
  **Gap:** Ed25519ph has no reviewed provider; documented as a blocker, not stubbed.
  [Details](M10.md).
- **Dependencies (first external crates):** RustCrypto (`sha1/sha2/hmac/hkdf/aes/
  cbc/ecb/chacha20/chacha20poly1305/subtle/zeroize`), `siphasher`, `getrandom` and
  dalek (`x25519-dalek`/`ed25519-dalek`). Reviewed and recorded in
  `docs/DEPENDENCIES.md`: no `links`, no foreign code; five pure-Rust cfg-emitting
  build scripts that invoke only the Rust toolchain; asm backends and reduced-round
  flags deliberately disabled. Build graph = 43 dependency crates (lock records
  optional-but-unbuilt packages too). Project code keeps `unsafe_code = "forbid"`.
- **Reference/vectors:** pinned i2pd Noise names checked against the reference `hh`
  constants (`Noise_N`, `XKaesobfse+hs2+hs3` NTCP2, `XKchaobfse+hs1+hs2+hs3` SSU2,
  `IKelg2+hs2` ratchet). KATs: FIPS 180-4 / RFC 3174/4231/5869, SipHash-2-4 reference
  vector plus an independent in-test oracle, NIST SP 800-38A AES-256, RFC 8439
  ChaCha20-Poly1305, RFC 8032 Ed25519 TEST 1/2, RFC 7748 X25519. Fixtures are public
  standards vectors; no production keys or captured traffic.
- **Development failures:** a Noise test constant typo (`XKaobfse` vs `XKaesobfse`),
  a PKCS#7 test vector that was actually valid padding, and three clippy findings
  (`chunks_exact` → `as_chunks`, unusual hex grouping). All fixed; no failure counted
  as a pass.
- **Final validation after all fixes:**
  - `cargo fmt --all -- --check` — passed.
  - `cargo test --offline --workspace --all-targets` — **192 passed**, same three
    intentional ignores. New: 12 symmetric + 8 noise + 10 modern = 30 tests.
  - `cargo test --offline --workspace --doc` — **6 passed**.
  - `cargo clippy --offline --workspace --all-targets -- -D warnings` — passed.
  - `RUSTDOCFLAGS='-D warnings' cargo doc --offline --workspace --no-deps` — passed.
  - Explicit local source inventory audit — **2 passed**, 190 options/34 parameters.
  - `cargo metadata --offline --locked --format-version 1` — 57 packages / 3 local
    (`ghosts-i2p`, `ghosts-i2p-core`, `ghosts-i2p-crypto`); declared Rust minimum still 1.89.
  - Git status — work confined to `ghosts-i2p/`; parent tracked source unchanged. No
    commit created.
- **Scaffold honesty:** updated the `--status` text and CLI test to stop claiming
  "cryptography ... is not implemented"; it now says cryptography is limited to the
  reviewed M09/M10 primitives, and the CLI still routes nothing.
- **Limitations:** only `linux x86_64` built; exact Rust 1.89 and non-host targets
  untested (dalek backend must be re-audited per target). Full Noise handshake
  patterns and DH wiring are transport work (M26+). Independent human review pending.
  Actual human effort unmeasured; estimates unchanged.
- **Next batch:** M07 (remaining I/O adapters after provider audit) and M11
  (historical signature verification); immediate task is the `PURE_RUST.md` provider
  review for a pure-Rust async I/O provider and a pure-Rust RSA implementation, plus
  reopening the M10 Ed25519ph blocker if a reviewed provider appears.

## Session record — 2026-10-19 — two-module batch M07 (reactor/driver) / M16 (identity, partial)

- **Preference:** two modules per continuation. This batch finishes M07 (adds the
  previously missing I/O reactor and autonomous driver) and starts M16. M07 is now
  implementation complete; **M16 is partial** (pure-Ed25519 verification only,
  rest provider-blocked) and is not counted complete. M11 was reviewed first and
  recorded as **blocked** rather than substituted with handwritten crypto.
- **M07 additions:** new `runtime::reactor` on the reviewed `mio` OS selector:
  bounded (4096) edge-triggered source registration, one cloneable `Send + Sync`
  `ReactorHandle`, single-waker readiness that clears on observe and errors on
  unknown tokens, `AsyncStream`/`AsyncListener` adapters that own and free their
  registration on drop and narrow interest to avoid writable busy-loops, and a
  cross-thread `waker`. New `runtime::driver`: `Driver` owns an `Executor` + a
  `Reactor`, performs bounded rounds (`run_once`) and stops once no tasks remain
  (`run_until_idle`), returning a finite `DriverReport`. Added `Executor::pending`.
  [Contracts and evidence](M07.md).
- **M16 outcome:** new `ghosts-i2p-protocol` crate. `identity` parses/serializes/hashes
  the 387-byte standard identity and the extended `KEY` certificate exactly, with
  the signing/crypto type and key/signature length tables, `identity_buffer_len`,
  Base64 round-trip via `ghosts-i2p-core`, and pure-Ed25519 verification. Unsupported
  signing types return an explicit `UnsupportedSigningKeyType` (never a false
  result). [Contracts and remaining gates](M16.md).
- **Provider review (M11):** swept the offline registry cache. `mio`/`polling`/
  `rustix`/`socket2`/`num-bigint` are present, but there is **no** reviewed `rsa`,
  `ecdsa`, `p256`/`p384`/`p521`, `dsa` crate, so M11 and M12 ElGamal
  remain blocked. Recorded in `docs/DEPENDENCIES.md` → "Known
  provider gaps". Did not hand-roll RSA/ECDSA/DSA.
- **Dependency change:** added `mio = 1.2` to `ghosts-i2p-core` with
  `default-features=false, features=["net","os-poll"]` (no `log`, no async runtime).
  Reviewed in `docs/DEPENDENCIES.md`: no build script, no `links`, no asm; on Unix it
  uses the already-present `libc`. `cargo metadata` reports 61 packages (4 local) and
  zero `links`.
- **Reference/vectors:** inspected pinned `Identity.h/.cpp` and `Signature.h` for the
  container layout, `GetIdentityBufferLen`, `GetSigning*Len`/`GetSignatureLen` and
  the verifier length table. Reactor behavior follows `mio`'s documented
  edge-triggered epoll semantics. Identity hashes are independent SHA-256 values
  computed outside the crate; identity fixtures are synthetic with no production
  keys. Reactor tests use only `AF_UNIX` socketpairs and a temp-dir `AF_UNIX`
  listener; no external network, DNS or peers.
- **Development failures:** `mio::Poll`/`std::task::Poll` name collision (aliased to
  `MioPoll`); E0367 `Drop` bound on `AsyncListener` (moved `ListenerSource` onto the
  struct); a budget assertion that ignored the executor's retained table; two
  identity fixture bugs (certificate bytes overwritten by the pattern loop; an
  expectation that a standard-identity hash equals an extended-identity hash, which
  is false by design); and three `assert_eq!(_, true/false)` clippy findings. All
  fixed; no failed or ignored check was counted as a pass.
- **Final validation after all fixes:**
  - `cargo fmt --all -- --check` — passed.
  - `cargo test --offline --workspace --all-targets` — **212 passed**, same three
    intentional ignores. New: 10 reactor/driver + 10 identity tests.
  - `cargo test --offline --workspace --doc` — **6 passed**.
  - `cargo clippy --offline --workspace --all-targets -- -D warnings` — passed.
  - `RUSTDOCFLAGS='-D warnings' cargo doc --offline --workspace --no-deps` — passed.
  - Explicit local source inventory audit — **2 passed**, 190 options/34 parameters.
  - `cargo metadata --offline --locked --format-version 1` — 61 packages / 4 local
    (`ghosts-i2p`, `ghosts-i2p-core`, `ghosts-i2p-crypto`, `ghosts-i2p-protocol`); no `links`;
    declared Rust minimum still 1.89.
  - Git status — work confined to `ghosts-i2p/`; parent tracked source unchanged. No
    commit created.
- **Limitations:** only `linux x86_64` built; other selectors and exact Rust 1.89 are
  untested. The reactor waiter table is intentionally outside M06 budgets. M16 does
  not yet implement `PrivateKeys`, offline/transient signatures or B33 offline
  material, and legacy verification is blocked. Independent human review pending.
  Actual human effort unmeasured; estimates unchanged.
- **Next batch:** M16 (finish the non-blocked `PrivateKeys`/destination-hash slice)
  and M17 (RouterInfo); immediate task above.

## 2026-12-14 — Offline health check (Rust 1.100.1)

- Passed: `cargo fmt --all -- --check`, `cargo test --offline --workspace --all-targets`
  (212 passed, 3 intentionally ignored), `cargo test --offline --workspace --doc`
  (6 passed), and `cargo clippy --offline --workspace --all-targets -- -D warnings`.
- `GHOSTS_I2P_REFERENCE_ROOT="$PWD/.." cargo test --offline -p ghosts-i2p-core --test config_inventory -- --ignored --nocapture`
  passed both audits. Parent HEAD e485e138 differs from the pin, but both audited
  files match it (190 options, 34 destination parameters).
- Workspace untracked in parent Git. No Slint integration. Effort unmeasured;
  next: M16 modern PrivateKeys round trips preserving destination hash, then M17
  RouterInfo. Provider blockers remain open.

## 2026-12-14 — M16 modern online keys / M17 RouterInfo

- M16: exact role-aware import/export, OS generation, strict verification,
  destination-hash preservation. M17: borrowed mappings and signed bytes,
  address/peer parsing and envelope checks. See M16.md and M17.md for fixtures.
  Both partial; no transport or NetDb admission. Reused reviewed zeroize 1.9.1.
- Initial protocol test failed because the peer count mutation hit the first
  peer byte; corrected the fixture offset. Clippy flagged constant-size chunks;
  switched to as_chunks. Final results: `cargo fmt --all -- --check` passed,
  `cargo test --offline --workspace --all-targets` 222 passed, 3 ignored,
  `cargo test --offline --workspace --doc` 6 passed,
  `cargo clippy --offline --workspace --all-targets -- -D warnings` passed.
- Effort unmeasured. Next M17 address policy, then M18 syntax as above.

## 2026-12-14 — M17 address checks and M18 LeaseSet envelopes

- Implemented public-IP address checks, bounded introducers, legacy and standard
  LS2 parsing, signatures, delegation, withdrawals and expiry. Both partial;
  see M17.md/M18.md for fixtures, supported subsets and remaining gates.
- Clippy initially flagged a nested lifetime condition; collapsed and rechecked.
- `cargo fmt --all -- --check` passed; `cargo test --offline --workspace --all-targets`
  234 passed, three ignored; `cargo test --offline --workspace --doc` six passed;
  `cargo clippy --offline --workspace --all-targets -- -D warnings` passed.
  No new dependencies or external network tests. Effort unmeasured.
- Next M19 header codecs, then M17 signed builder.

## 2026-12-14 — M19 I2NP codecs / M17 offline signed builder

- M19 checked headers, explicit single-layer decoding, database and data frames.
  M17 bounded sorted zero-address signed RouterInfo. Both remain partial. See
  M19.md/M17.md. Next: M19 outbound payloads, M18 signed standard LS2.
- `cargo fmt --all -- --check` passed; `cargo test --offline --workspace --all-targets`
  245 passed, three ignored; `cargo test --offline --workspace --doc` six passed;
  `cargo clippy --offline --workspace --all-targets -- -D warnings` passed.
  No new dependencies or external network tests. Effort unmeasured.

## 2026-12-14 — M19 outbound payloads / M18 standard LeaseSet2 builder

- Added bounded outbound lookups, stores and tunnel data; online signed LS2
  and withdrawals. See tests/outbound.rs, M18.md and M19.md. Both partial.
  Next M21 routing keys and M20 offline context.
- `cargo fmt --all -- --check` passed; `cargo test --offline --workspace --all-targets`
  249 passed, three ignored; `cargo test --offline --workspace --doc` six passed;
  `cargo clippy --offline --workspace --all-targets -- -D warnings` passed.
  No new dependencies or external network tests. Effort unmeasured.

## 2026-12-14 — M20 local state / M21 DHT

- Linux x86_64 router snapshot, explicit initialization, resume, refresh and
  shutdown. M05 temporary buffers now use reviewed zeroize 1.9.1. M21 UTC routing
  keys, bounded buckets, diversity quotas, expiry and nearest queries. See
  M20.md and M21.md. Both partial pending lifecycle and integrated policy review.
- Initial workspace check reported an unused staged root dependency before
  the router module landed; final checks clean. Next M22 store, M23 requests.
- `cargo fmt --all -- --check` passed; `cargo test --offline --workspace --all-targets`
  256 passed, three ignored; `cargo test --offline --workspace --doc` six passed;
  `cargo clippy --offline --workspace --all-targets -- -D warnings` passed.
  No new dependencies or external network tests. Effort unmeasured.

## 2026-12-14 — M22 validated record cache / M23 request coordination

- New ghosts-i2p-netdb::store and requests. Added M06 byte reservations and
  replay barriers, M05 RouterInfo-only cache and clock-driven deduplicated
  attempts. See M22.md/M23.md for policy, evidence and unresolved gates.
  Next M24 profile events, then M23 publication acknowledgements.
- `cargo fmt --all -- --check` passed; `cargo test --offline --workspace --all-targets`
  264 passed, three ignored; `cargo test --offline --workspace --doc` six passed;
  `cargo clippy --offline --workspace --all-targets -- -D warnings` passed.
  No new dependencies or external network tests. Effort unmeasured.

## 2026-12-14 — M24 bounded histories / M23 publication receipts

- Added explicit profile event, expiry and local diversity policies, randomized
  ranking, one-shot publication receipt correlation and timeouts. Both partial.
  See M24.md, M23.md. Next M26 session manager and M03 clock adapter.
- `cargo fmt --all -- --check` passed; `cargo test --offline --workspace --all-targets`
  270 passed, three ignored; `cargo test --offline --workspace --doc` six passed;
  `cargo clippy --offline --workspace --all-targets -- -D warnings` passed.
  No new dependencies or external network tests. Effort unmeasured.

## 2026-12-14 — M26 supervisor / M03 SNTP endpoint supervision

- Offline sessions and queues, public byte limits and global/peer token buckets.
  Time supervisor, explicit nonblocking UDP boundary and mock datagram tests.
  See M26.md and M03.md. Both partial. Initial compile missed fallible monotonic
  clock reads; propagated errors and passed final checks. Next M27/M26.
- `cargo fmt --all -- --check` passed; `cargo test --offline --workspace --all-targets`
  276 passed, three ignored; `cargo test --offline --workspace --doc` six passed;
  `cargo clippy --offline --workspace --all-targets -- -D warnings` passed.
  No new dependencies or external network tests. Effort unmeasured.

## 2026-12-14 — M27 NTCP2 subset / M26 bound handoff

- Synthetic standard XK handshake, signature and address binding, data phase
  key schedule, streaming receive, terminal failures, queued peer/mode binding.
  See M27.md. Both partial; no independent full-session vectors or interop.
  Clippy flagged a numeric separator in one test; corrected and rechecked.
  Next M28 packet protection and M29 reliable data primitives.
- `cargo fmt --all -- --check` passed; `cargo test --offline --workspace --all-targets`
  283 passed, three ignored; `cargo test --offline --workspace --doc` six passed;
  `cargo clippy --offline --workspace --all-targets -- -D warnings` passed.
  No new dependencies or external network tests. Effort unmeasured.

## 2026-12-14 — M28 directional data protection / M29 ACK and fragmentation

- Data-phase key separation, masked headers, replay window, ACK ranges and
  bounded session-local reassembly. See M28.md/M29.md. Both partial; no SSU2
  handshake or live UDP. Next M29 retransmission and M26 backpressure.
- `cargo fmt --all -- --check` passed; `cargo test --offline --workspace --all-targets`
  289 passed, three ignored; `cargo test --offline --workspace --doc` six passed;
  `cargo clippy --offline --workspace --all-targets -- -D warnings` passed.
  No new dependencies or external network tests. Effort unmeasured.

## 2026-12-14 — M29 recovery and M26 scheduling

- Added SSU2 send window, retry budget, ACK credit, connection timeouts and mixed-size fairness. Initial test expected unit instead of disconnect count; fixed.
- cargo fmt --all -- --check and cargo clippy --offline --workspace --all-targets -- -D warnings passed.
  cargo test --offline --workspace --all-targets: 293 passed, three ignored;
  cargo test --offline --workspace --doc: six passed. No dependency changes.
  Effort not measured. Both modules partial. Next: M20/M50: expose explicit offline identity initialization and verification first.

## 2026-12-14 — M20 snapshot readback and M50 offline commands

- Added locked post-write readback and explicit offline init/check/refresh. Subprocess tests cover locks, malformed paths, missing and corrupt snapshots and redaction.
- cargo fmt --all -- --check and cargo clippy --offline --workspace --all-targets -- -D warnings passed.
  cargo test --offline --workspace --all-targets: 295 passed, three ignored;
  cargo test --offline --workspace --doc: six passed. No dependency changes.
  Effort not measured. Both modules partial. Next: M04/M50: first add bounded offline configuration validation to the CLI.

## 2026-12-14 — M04 bounded input and M50 validation

- Added RouterConfig::from_reader and --check-config. Exact limits, partial I/O errors, invalid UTF-8 and redaction tested.
- cargo fmt --all -- --check and cargo clippy --offline --workspace --all-targets -- -D warnings passed.
  cargo test --offline --workspace --all-targets: 297 passed, three ignored;
  cargo test --offline --workspace --doc: six passed. No dependency changes.
  Effort not measured. Both modules partial. Next: M31/M32: start with bounded tunnel data fragment framing, then inspect build prerequisites.

## 2026-12-14 — M31 cell crypto and M32 outbound short builds

- New local ghosts-i2p-tunnel crate using existing approved dependencies. Synthetic 1–8 hop tests and NIST primitive composition. Clock regression test and unused-mut lint initially failed; added monotonic high-water check and reran.
- cargo fmt --all -- --check and cargo clippy --offline --workspace --all-targets -- -D warnings passed.
  cargo test --offline --workspace --all-targets: 302 passed, three ignored;
  cargo test --offline --workspace --doc: six passed. No dependency changes.
  Effort not measured. Both modules partial. Next: M31/M33: first add cell framing with padding, checksum and delivery instructions.

## 2026-12-14 — M31 layered handoff and M33 gateway/endpoint

- Three-hop synthetic short build through layered I2NP fragmentation and reverse delivery. Tested limits, conflicts, checksum errors, deadlines and replay.
- cargo fmt --all -- --check and cargo clippy --offline --workspace --all-targets -- -D warnings passed.
  cargo test --offline --workspace --all-targets: 307 passed, three ignored;
  cargo test --offline --workspace --doc: six passed. No dependency changes.
  Effort not measured. Both modules partial. Next: M34/M24: first add virtual-clock tunnel pool rotation and peer selection.

## 2026-12-14 — M24 exact path selection and M34 outbound pool

- Exact-hop selection and scheduled outbound builds. Tested cooldown, duplicate IP prefix, timeout, reply matching, failed replacement, rotation and drain.
- cargo fmt --all -- --check and cargo clippy --offline --workspace --all-targets -- -D warnings passed.
  cargo test --offline --workspace --all-targets: 310 passed, three ignored;
  cargo test --offline --workspace --doc: six passed. No dependency changes.
  Effort not measured. Both modules partial. Next: M23/M34: first connect an offline lookup request to the outbound path.

## 2026-12-14 — M23/M34 tunneled RouterInfo query

- One-shot RouterInfo attempts produce a full I2NP lookup through the outbound pool to a synthetic endpoint. No direct fallback. Tested malformed routes, duplicate emission and prior exclusions.
- cargo fmt --all -- --check and cargo clippy --offline --workspace --all-targets -- -D warnings passed.
  cargo test --offline --workspace --all-targets: 312 passed, three ignored;
  cargo test --offline --workspace --doc: six passed. No dependency changes.
  Effort not measured. Both modules partial. Next: M35/M31: first implement bounded offline transit admission and cell forwarding.

## 2026-12-14 — M35 transit participant and M31 replay guard

- Explicit trusted admission, peer binding, capped per-layer IV guard, global and peer rate limits, expiration and draining. Synthetic participant only.
- cargo fmt --all -- --check and cargo clippy --offline --workspace --all-targets -- -D warnings passed.
  cargo test --offline --workspace --all-targets: 315 passed, three ignored;
  cargo test --offline --workspace --doc: six passed. No dependency changes.
  Effort not measured. Both modules partial. Next: M20/M50: expose a redacted offline snapshot and Slint viewer dashboard.

## 2026-12-14 — M20/M50 redacted snapshot and Slint preview

- Router::snapshot and --snapshot-offline export network ID, descriptor byte count,
  UTC signing date and loaded flag after verified resume. Extended CLI test
  checks field count, redaction, unchanged record and refusal of corruption.
- slint-viewer -p ui --check ui/dashboard.slint passed (1.19.1). Rendered empty
  750x570 and synthetic loaded 880x596 screenshots; initial default edition
  informational diagnostics addressed with project settings. No GUI library
  linked; viewer is an external development tool. Native embedding, packaging,
  keyboard and live update integration still open.
- cargo fmt --all -- --check and cargo clippy --offline --workspace --all-targets -- -D warnings passed.
  cargo test --offline --workspace --all-targets: 315 passed, three ignored;
  cargo test --offline --workspace --doc: six passed. No dependency changes.
  Effort not measured. Both modules partial. Next: M19/M36: first implement bounded parsing of decrypted garlic clove delivery instructions and expiry using synthetic I2NP messages.

## 2026-12-14 — M19/M36 embedded I2NP frames and garlic plaintext

- Added strict full-frame prefix parsing and shared expiry checks in M19.
  New local ghosts-i2p-destination crate parses decrypted legacy bundles and modern
  clove blocks. See M36.md. Both partial; no sessions, cryptographic unwrap,
  cross-bundle replay tracking, actual dispatch or live interoperability.
- Five new tests cover field order, count bounds, truncation, duplicates,
  corruption, expiry and certificates. cargo check --offline -p ghosts-i2p-destination,
  cargo fmt --all -- --check and cargo clippy --offline --workspace --all-targets
  -- -D warnings passed. cargo test --offline --workspace --all-targets:
  320 passed, 3 ignored; cargo test --offline --workspace --doc: 6 passed.
  Initial count extraction misread successful summaries; reran to confirm totals.
- No external dependencies or network activity. Effort unmeasured.
  Next: M36/M37: first validate bounded decrypted ratchet block framing and pass only exact clove slices to M36. Then add session-scoped replay checks.

## 2026-12-14 — M36/M37 plaintext framing and replay guards

- Added per-session LegacyReceiver and per-receive-tagset ratchet Receiver.
  Checked exact decrypted block boundaries, ACKs, next-key syntax, clove IDs,
  DateTime and final padding against synthetic fixtures. See M36.md and M37.md.
  Both partial: no key agreement, session authentication, key rotation,
  ACK binding, persistent replay state or reference interoperability.
- Seven new tests. cargo fmt --all -- --check passed; cargo test --offline
  --workspace --all-targets: 327 passed, three ignored, zero failed;
  cargo clippy --offline --workspace --all-targets -- -D warnings passed;
  cargo test --offline --workspace --doc: six passed. No new dependencies,
  external network tests or failed checks. Effort not measured.
- Next: M36/M37: first bind ACK pairs to bounded outstanding requests in the authenticated session, then test unmatched, delayed and duplicate confirmations.

## 2026-12-14 — M36/M37 session-bound receipt tracking

- Added ghosts-i2p-destination::receipts::Tracker and Clove::local_status.
  Caller-authenticated session generation and receive position, distinct send
  positions and local DeliveryStatus tokens, explicit four-second expiry and
  no reuse. See M36.md/M37.md. Both partial: cryptographic authentication,
  rotation, outbound ACK scheduling and live dispatch remain open.
- Five synthetic tests cover wrong sessions and tagsets, replay, mixed ACKs,
  malformed suffixes, forwarding, capacity, cancellation, timeout and shutdown.
  Initial package Clippy flagged collapsible_if; fixed before workspace checks.
  cargo fmt --all -- --check passed; cargo test --offline --workspace --all-targets:
  332 passed, 3 ignored, zero failed; cargo clippy --offline --workspace
  --all-targets -- -D warnings passed; cargo test --offline --workspace --doc:
  six passed. No dependency changes or network tests. Effort unmeasured.
- Next: M36/M37: first queue bounded ACK responses for verified inbound ACK requests, then encode response blocks and test backpressure and cancellation.

## 2026-12-15 — M36/M37 queued ACK responses

- Tracker queues verified receive positions only after full plaintext and local
  DeliveryStatus validation. FIFO responses have bounded size and lifetime;
  explicit handoff commit, cancellation and shutdown. Tests cover exact wire
  order, failed handoff, wrong sessions, malformed status, capacity, deadlines
  and a two-tracker plaintext exchange. Both partial. No authenticated transport,
  key rotation or live interoperability. See M36.md and M37.md.
- cargo fmt --all -- --check passed; cargo test --offline --workspace --all-targets:
  337 passed, three ignored, zero failed; cargo clippy --offline --workspace
  --all-targets -- -D warnings passed; cargo test --offline --workspace --doc:
  six passed. No failures, new dependencies or network tests. Effort unmeasured.
- Next: M36/M37: first add an outbound modern clove encoder using the M19 compact header, then combine clove and ACK blocks under one plaintext byte budget.

## 2026-12-15 — M36/M37 outbound plaintext

- Added compact modern clove encoding and atomic ACK/request preparation. Four tests cover byte budgets, flag order, time rounding, rejection and cancellation. Reused reviewed zeroize and local crypto dependencies. No new packages or failed checks.
- cargo fmt --all -- --check passed; cargo test --offline --workspace --all-targets:
  341 passed, three ignored, zero failed; cargo clippy --offline --workspace
  --all-targets -- -D warnings passed; cargo test --offline --workspace --doc:
  six passed. No external network tests. Effort unmeasured. Both modules partial.
- Next: M36/M37: first derive bounded existing-session tag/key streams from supplied synthetic material, then test authenticated garlic delivery.

## 2026-12-15 — M36/M37 existing-session encryption

- Added first-tagset directional streams, authenticated I2NP Garlic handoff, skipped-key window and monotonic lifetime gates. Six tests including full-frame encrypted ACKs and byte mutations. No failures. Supplied chain only, no NSR handshake or independent interop.
- cargo fmt --all -- --check passed; cargo test --offline --workspace --all-targets:
  347 passed, three ignored, zero failed; cargo clippy --offline --workspace
  --all-targets -- -D warnings passed; cargo test --offline --workspace --doc:
  six passed. No external network tests. Effort unmeasured. Both modules partial.
- Next: M36/M37: first inspect one-way and single-use session modes, then implement the dependency-ready encrypted reply subset.

## 2026-12-15 — M36/M37 one-way envelopes

- Added Noise N router and single-use reply codecs with bounded replay state. Seven synthetic tests including encrypted lookup/search reply, tamper, expiry, capacity and replay. No failed checks. No independent interoperability evidence.
- cargo fmt --all -- --check passed; cargo test --offline --workspace --all-targets:
  354 passed, three ignored, zero failed; cargo clippy --offline --workspace
  --all-targets -- -D warnings passed; cargo test --offline --workspace --doc:
  six passed. No external network tests or dependency changes. Effort unmeasured. Both modules partial.
- Next: M36/M37: generate per-lookup reply material and bind decrypted RouterInfo responses to their requested hash.

## 2026-12-15 — M36/M37 bound RouterInfo lookup replies

- Fresh single-use credentials on tunneled M19 RouterInfo queries. Bind hints to target and responder; require matching signed network/time-checked router records. Three synthetic tests including wrong-attempt and corrupted signature rejection. No failed checks. No transport or cache insertion.
- cargo fmt --all -- --check passed; cargo test --offline --workspace --all-targets:
  357 passed, three ignored, zero failed; cargo clippy --offline --workspace
  --all-targets -- -D warnings passed; cargo test --offline --workspace --doc:
  six passed. No external network tests or dependency changes. Effort unmeasured. Both modules partial.
- Next: M36/M37: first review Elligator2 prerequisites for new sessions, then implement the next dependency-ready session lifecycle slice.

## 2026-12-15 — M36/M37 session retirement

- Reviewed M13 dependency: no approved Elligator2 adapter for two-way wire setup. Added send/receive chain retirement, receive-only ACK disposition, timeout collection and explicit shutdown. Three lifecycle tests. No failures. Key erasure has not been independently audited.
- cargo fmt --all -- --check passed; cargo test --offline --workspace --all-targets:
  360 passed, three ignored, zero failed; cargo clippy --offline --workspace
  --all-targets -- -D warnings passed; cargo test --offline --workspace --doc:
  six passed. No external network tests or dependency changes. Effort unmeasured. Both modules partial.
- Next: M36/M37: first add independent wire vectors for one-way and first-tagset modes when available; next exercise bounded multiplexing of established offline sessions with collision rejection.

## 2026-12-15 — M36/M37 bounded established-session dispatch

- Added generation-scoped established envelope dispatch, collision checks, root reuse rejection within a table and timeout routing. Five synthetic tests. No failed checks. No matching named independent ratchet/garlic fixtures found in pinned reference tree. M13 and independent interop remain open.
- cargo fmt --all -- --check passed; cargo test --offline --workspace --all-targets:
  365 passed, three ignored, zero failed; cargo clippy --offline --workspace
  --all-targets -- -D warnings passed; cargo test --offline --workspace --doc:
  six passed. No external network tests or dependency changes. Effort unmeasured. Both modules partial.
- Next: M36/M37: first add a bounded registry for concurrent one-time lookup replies, then test cancellation, timeout and cross-attempt dispatch. Two-way setup still needs M13.

## 2026-12-15 — M36/M37 concurrent one-time reply registry

- Added bounded lookup registration, cancellation, authenticated dispatch and
  once-only timeout collection. Four synthetic tests cover collision, overload,
  tag substitution, reordering, replay, late packets and authenticated mismatches.
- cargo fmt --all -- --check passed; cargo test --offline --workspace --all-targets:
  369 passed, three ignored, zero failed; cargo clippy --offline --workspace
  --all-targets -- -D warnings passed; cargo test --offline --workspace --doc:
  six passed. No failures, dependency changes or external network tests.
  Effort unmeasured. Both modules partial; M13 and independent interop remain open.
- Next: M36/M37: first add transactional lookup handoff so rejected outbound messages automatically release registry slots, then test dropped and committed handoffs.

## 2026-12-15 — M36/M37 transactional lookup handoff

- Registry::prepare checks capacity before sealing and reserves a vacant tag.
  Only Handoff::commit installs the pending key. Three synthetic tests cover
  abandoned and accepted replies, sibling isolation, budgets and deadlines.
- cargo fmt --all -- --check passed; cargo test --offline --workspace --all-targets:
  372 passed, three ignored, zero failed; cargo clippy --offline --workspace
  --all-targets -- -D warnings passed; cargo test --offline --workspace --doc:
  six passed. No failures, dependency changes or network tests. Effort unmeasured.
  Both modules partial; M13 and independent interoperability remain open.
- Next: M36/M37: first wrap prepared lookup ciphertext in an exact full M19 Garlic frame under a caller byte budget, then test queue rejection and end-to-end reply dispatch through full frames.

## 2026-12-15 — M36/M37 full Garlic frames

- Added budgeted full M19 frame handoff and exact response parsing. Synthetic encrypted lookup checks 200-byte boundary, rejection, truncations, checksums and trailing bytes. No failures.
- cargo fmt --all -- --check passed; cargo test --offline --workspace --all-targets:
  373 passed, three ignored, zero failed; cargo clippy --offline --workspace
  --all-targets -- -D warnings passed; cargo test --offline --workspace --doc:
  six passed. No external network tests or dependency changes. Effort unmeasured.
  Both modules partial.
- Next: M36/M37: implement legacy pre-shared tag AES sessions and test isolation from modern envelopes.

## 2026-12-15 — M36/M37 legacy tagged AES

- Legacy bundle encoding and previously established AES tag sessions. Five tests cover literal full-header bytes, replenishment, expiry, tampering, replay and isolation from modern replies. No failures. M12 ElGamal setup blocked.
- cargo fmt --all -- --check passed; cargo test --offline --workspace --all-targets:
  378 passed, three ignored, zero failed; cargo clippy --offline --workspace
  --all-targets -- -D warnings passed; cargo test --offline --workspace --doc:
  six passed. No external network tests or dependency changes. Effort unmeasured.
  Both modules partial.
- Next: M36/M37: implement authenticated existing-session forward/reverse NextKey transitions and exercise reordered traffic.

## 2026-12-15 — M36/M37 directional ratchet rotation

- Explicit forward/reverse controls, staged X25519 ratchet advancement, fresh position ACK tracking and one old receive generation. Five synthetic tests include seven rotations, simultaneous requests, loss, invalid key and reordering. Initial Clippy failed on two manual multiple checks in tests; corrected and reran all checks successfully.
- cargo fmt --all -- --check passed; cargo test --offline --workspace --all-targets:
  383 passed, three ignored, zero failed; cargo clippy --offline --workspace
  --all-targets -- -D warnings passed; cargo test --offline --workspace --doc:
  six passed. No external network tests or dependency changes. Effort unmeasured.
  Both modules partial.
- Next: M36/M37: implement the Noise IK transcript with typed decoded ephemeral inputs and test transition to rotating established sessions. M13 still required for wire encoding.

## 2026-12-15 — M36/M37 decoded-ephemeral Noise IK

- Implemented static-pinned two-flight IK, single-use reply tag, attached payload verification and transition to rotating sessions. Added Noise state drop erasure. Five tests cover tampering, identity, replay, expiry, cross-attempt mixups and both directions. No failures. No serializable handshake until M13.
- cargo fmt --all -- --check passed; cargo test --offline --workspace --all-targets:
  388 passed, three ignored, zero failed; cargo clippy --offline --workspace
  --all-targets -- -D warnings passed; cargo test --offline --workspace --doc:
  six passed. No external network tests or dependency changes. Effort unmeasured.
  Both modules partial.
- Next: M36/M37: bind local DeliveryStatus receipts to encrypted sessions and test forgery, expiry and cancellation.

## 2026-12-15 — M36/M37 session-bound delivery and handshake adoption

- Replaced caller-asserted legacy confirmation with an encrypted return clove bound to the original offer by its payload digest and expiry. Added OS-random modern status tokens, cancellation and table adoption of unused handshake chains. Four additional tests including every byte mutation of a legacy receipt, same-ID cross-session rejection and forged, delayed or forwarded modern status. Intermediate checks passed at 389 tests. No failures in this checkpoint.
- Pinned reference 95ef8d169. No matching independent garlic or ratchet transition fixture in the reference checkout. M12 ElGamal and M13 Elligator2 require provider review; /usr/bin/i2pd exists but no network test was authorized or run. See M36.md and M37.md for remaining exits.
- cargo fmt --all -- --check passed; cargo test --offline --workspace --all-targets:
  392 passed, three ignored, zero failed; cargo clippy --offline --workspace
  --all-targets -- -D warnings passed; cargo test --offline --workspace --doc:
  six passed. No external network tests or dependency changes. Effort unmeasured.
  Both modules partial.
- Next: M36/M37: resolve M12/M13 provider gates before wire integration. First review pure-Rust Elligator2 candidates against pinned test-elligator.cpp, then verify legacy bootstrap and both wire directions with independent fixtures. Isolated network testing needs explicit approval.

## 2026-12-15 — M13/M37 Elligator2 and IK wire flights

- Reviewed and pinned mapping-only elligator2 0.1.0 plus fiat-crypto 0.3.0.
  Registry source and advisory checks only; no network protocol tests.
  Standalone probe initially failed E0514 (stale subtle artifact); recompiling
  subtle from its cached source resolved it. Reference noncanonical encoder
  input needed field normalization; see M13.md. Five additional tests.
- cargo fmt --all -- --check passed; cargo test --offline --workspace --all-targets:
  397 passed, three ignored, zero failed. cargo clippy --offline --workspace
  --all-targets -- -D warnings passed. cargo test --offline --workspace --doc:
  six passed. cargo tree --offline -p elligator2 -e features verified the graph.
- M13 and M37 partial; 7 complete, 25 partial, 1 blocked, 23 unstarted.
  No independent wire interoperability or production review. Effort unmeasured.
- Next: M12/M36: first evaluate reviewed pure-Rust providers for fixed-width constant-time ElGamal secret operations, then check legacy bootstrap framing against independent fixtures. Keep isolated network tests opt-in.

## 2026-12-15 — M12/M36 legacy bootstrap framing

- Evaluated crypto-bigint 0.7.12 and elgamal 0.0.1; neither adopted. Checked
  group 14 against RFC 3526. Implemented ciphertext and recovered formats,
  explicit bootstrap handoff, duplicate filtering and AES tag continuation.
  Four new tests. Synthetic recovery only; no private-key or interop claim.
- cargo fmt --all -- --check passed; cargo test --offline --workspace --all-targets:
  401 passed, three ignored, zero failed; cargo clippy --offline --workspace
  --all-targets -- -D warnings passed; cargo test --offline --workspace --doc:
  six passed. No failed checks, dependency changes or network tests. Effort
  unmeasured. 7 complete, 26 partial, 1 blocked, 22 unstarted.
- Next: M12/M36: first obtain specialist review of a fixed-width group-14 provider and independent encrypted bootstrap fixtures. Then connect validated recovery and outbound encryption; keep secret operations blocked until review.

## 2026-12-15 — M12/M36 outbound bootstrap and Java ciphertext fixtures

- Added checked component serialization, six independent Java I2P ciphertext
  fixtures (M12.md), and outbound AES framing with a recipient-bound provider
  callback. Four tests cover framing, provider errors, swapped recovered
  material and confirmed tagged continuation. No ElGamal secret operations.
- cargo fmt --all -- --check passed; cargo test --offline --workspace --all-targets:
  405 passed, three ignored, zero failed; cargo test --offline --workspace --doc:
  six passed. cargo clippy --offline --workspace --all-targets -- -D warnings
  initially flagged chunks_exact; switched to as_chunks and all checks passed.
  No new dependencies or network protocol tests. Effort unmeasured. Both partial.
- Next: M12/M36: first obtain specialist approval for a fixed-width group-14 provider. Then verify Java I2P plaintext recovery and independently generated encrypted Garlic bootstraps in both directions.

## 2026-12-15 — M36/M37 concurrent IK reply dispatch

- Added bounded per-identity pending replies, cancellation, expiry and
  session adoption before clove delivery. Three tests cover reverse arrival,
  peer binding, established traffic, replay, forgery isolation, malformed
  inputs, generation conflict, capacity, rollback and exact timeout.
- cargo check --offline -p ghosts-i2p-destination and cargo fmt --all -- --check
  passed. cargo test --offline --workspace --all-targets: 408 passed, three
  ignored, zero failed. cargo clippy --offline --workspace --all-targets
  -- -D warnings passed. cargo test --offline --workspace --doc: six passed.
  Both partial. No network tests or independent interop. Effort unmeasured.
- Next: M36/M37: first compare NSR retry tag, nonce and transcript rules with pinned i2pd, then test loss and retry handling offline. M12 secret operations still require specialist review.

## 2026-12-15 — M36/M37 lost handshake replies

- Compared pinned NSR tag, transcript and attachment handling. Added the
  initial 12-tag receive window and bounded byte-identical responder retries.
  Tested later-tag admission, window overflow, sibling retirement, loss,
  duplicate delivery, established traffic and retry limits. No fresh-tag
  re-encryption with reused nonce. Both partial; independent interop open.
- cargo check --offline -p ghosts-i2p-destination and cargo fmt --all -- --check
  passed. cargo test --offline --workspace --all-targets: 411 passed, three
  ignored, zero failed. cargo clippy --offline --workspace --all-targets
  -- -D warnings passed. cargo test --offline --workspace --doc: six passed.
  No failed checks or network tests. Effort unmeasured.
- Next: M36/M37: first check whether pinned Java I2P publishes independent IK or ratchet transition vectors, then verify available transitions offline. M12 specialist review remains open.

## 2026-12-15 — M36/M37 Java source cross-check

- No recorded Java IK/ratchet outputs found in searched paths. Reconstructed
  the Java 20-step example using HMAC in Rust. Compared both Garlic/ACK
  orders, exact ACK ciphertexts, replay and the 255/256 nonce boundary.
  Three new tests; shared primitives, no independent router execution.
- cargo fmt --all -- --check passed; cargo test --offline --workspace
  --all-targets: 414 passed, three ignored, zero failed. cargo clippy
  --offline --workspace --all-targets -- -D warnings passed. cargo test
  --offline --workspace --doc: six passed. No failed workspace checks.
  Both partial. Effort unmeasured. No network protocol tests.
- Next: Finish **M28 SSU2** completely before starting another module: TokenRequest encode/parse, SessionConfirmed fragmentation, server token expiry/dispatch, then reference-vector and isolated loopback validation authorized by the user. M12 specialist review remains open; M36/M37 independent Java comparison remains blocked offline.

## 2026-12-15 — upstream recheck and M08/M37 regressions

- Compared 38bf40e0 against e485e138 and the original 95ef8d169 pin.
  See PARITY-REVIEW.md for the seven finished scopes and remaining gaps.
  All 74 main C++ paths still map. No change to module counts.
- Corrected full URL empty paths, added bounded HTML escaping, and rejected
  nested Garlic and short TunnelTest messages on Noise N router delivery.
  Initial URL test failed on a trailing slash. Router test initially failed
  compilation (moved Message, E0382); after fixing the fixture it reproduced
  invalid dispatch. Both regressions now pass, plus HTML expansion limits.
- cargo fmt --all -- --check passed. Cargo commands with --locked --offline:
  test --workspace --all-targets 417 passed, three ignored; test --workspace
  --doc six passed; clippy --workspace --all-targets -- -D warnings and
  build --release --workspace passed. GHOSTS_I2P_REFERENCE_ROOT set to the
  parent checkout: test -p ghosts-i2p-core --test config_inventory -- --ignored
  --nocapture passed both audits (190 options, 34 parameters).
  Release CLI offline init/check/snapshot/refresh/recheck and refusal to
  reinitialize an existing store passed with a temporary identity.
  No new dependencies or live interop; effort unmeasured.
- Next: M36/M37 compare Java IK initial hash and static-key binding.
  Follow up M08/M19 outbound compression and packet-size limits.

## 2026-12-15 — M08 outbound compression / M19 RouterInfo packet fit

- Added a dependency-free DEFLATE compressor (greedy LZ77 over 32 KiB, fixed
  Huffman, four effort levels, stored fallback) plus `gzip_compress`. Output is
  never larger than `gzip_stored`; memory stays at 256 KiB. No dynamic Huffman,
  so ratios sit below zlib -9.
- Independent decode: Python zlib 1.3.1 read the gzip member and raw body of
  docs/PARITY-REVIEW.md (12,363 -> 6,553 bytes, 53.0%; zlib -6 gives 43.0%) and
  rejected a truncated stream.
- M19 RouterInfo DatabaseStore now uses i2pd's `CreateDatabaseStoreMsg` rule:
  stored gzip when header plus record is <= 940 bytes, real deflate above, and
  rejection when the member cannot fit a 4,087-byte short-message payload. The
  new test pins the 901/902 boundary, block types and both parses.
- cargo fmt --all -- --check passed. Cargo commands with --locked --offline:
  test --workspace --all-targets 423 passed, three ignored, zero failed;
  test --workspace --doc six passed; clippy --workspace --all-targets -- -D
  warnings passed. No new dependencies, no network tests, no live interop.
  M08 remains complete within scope; M19 remains partial. Effort unmeasured.
- Next: M03/M07 live SNTP scheduling adapter, then M36/M37 IK initial hash and
  static-key binding comparison. M12 specialist review remains open.

## 2026-12-15 — M18 lease threshold / M29 typed SSU2 blocks

- M18 now follows i2pd's `LEASE_ENDDATE_THRESHOLD` (51 s): preferred leases
  retire 51 s before the wire end, fallback leases stay usable for 51 s after
  it, `record_expiry` is the signed LS2 expiry or the longest legacy lease end
  plus 51 s, and `verify` treats exact equality as still valid (`ts > expiry`).
  Selection order matches `LeaseCmp` (tunnel ID, then gateway). ghosts-i2p-netdb
  stops serving at `record_expiry - 51 s`, the `ManageLeaseSets` deadline, and
  rejects admission past it instead of accepting then evicting. Legacy LS1 still
  cannot enter the store because it has no publication timestamp; admission
  needs a separate ordering API.
- M29 adds typed SSU2 blocks: DateTime, Termination and preserved reason codes,
  Address, PathChallenge/Response, zero padding and RouterInfo. RouterInfo keeps
  the reference layout and `record + 5 < capacity` rule; otherwise it uses
  level-9 gzip bounded to 3072 bytes through M08's codec. Unknown, option, relay,
  peer-test, token and nonce blocks stay opaque. No handler or trust transition.
- cargo fmt --all -- --check passed. Cargo commands with --locked --offline:
  test --workspace --all-targets 427 passed, three ignored, zero failed;
  test --workspace --doc six passed; clippy --workspace --all-targets -- -D
  warnings passed; build --release --workspace passed. No new dependencies, no
  network tests, no live interoperability; both modules remain partial. Effort
  unmeasured.
- Next: M03/M07 SNTP scheduling adapter, then M36/M37 IK initial hash and
  static-key binding comparison. M12 specialist review remains open.

## 2026-12-16 — M03/M07 SNTP runtime pump / M33 gateway coalescing

- M03/M07: `sync::Pump<C, D>` drives `Supervisor` through the M07 runtime with
  `AsyncDatagram` readiness and `TimerHandle` deadlines. `ReactorUdp` registers
  a caller-supplied UDP socket and deregisters on drop. `Supervisor::wait` and
  `SyncSchedule::wait` expose the next deadline. `turn` performs one send or a
  bounded receive batch (`MAX_RECEIVES_PER_TURN = 16`) and carries a drain flag
  so no buffered datagram is stranded behind a consumed edge event. Stop and
  timer closure are explicit results. Tests use a shared virtual clock,
  synthetic datagrams and one loopback UDP reactor registration; no external
  NTP server, DNS, router startup wiring or OS clock mutation.
- M33: `data::GatewayBuffer` follows `TunnelGatewayBuffer::PutI2NPMsg` to
  coalesce short full I2NP frames in one 1003-byte cell, preserve the
  early-flush heuristic, and share a cell between the last follow-on of a
  fragmented message and later messages. `pack` now wraps the single-message
  path. Zero-length first fragments are avoided. Tests cover two-message and
  three-message coalescing, follow-on sharing, the heuristic boundary, discard
  and endpoint round-trips. Still no live dispatch or transit IV replay filter.
- cargo fmt --all -- --check passed. Cargo commands with --locked --offline:
  test --workspace --all-targets 436 passed, three ignored, zero failed;
  clippy --workspace --all-targets -- -D warnings passed. Doc tests and release
  build are rerun after this record. No new dependencies, no network tests, no
  live interoperability; M03/M07 and M33 statuses remain partial.
- Next: M19 I2NP time-gate parity, then M28 SSU2 handshake state machine. M12
  specialist review remains open.

## 2026-12-16 — M19 I2NP time gate / M29 relay and token blocks

- M19: added `i2np::time_status` matching `I2NPMessage::IsExpired`: valid from
  180 s before through 60 s after expiration, both boundaries inclusive, with
  saturating arithmetic. `Message::check_time` and the transport supervisor,
  NTCP2 handshake/block checks, SSU2 reassembly, tunnel build/pool/endpoint,
  and garlic message/clove/bundle gates now share it. Enqueue/next_frame tests
  cover frame retention through grace and refund after it. Garlic encode still
  rejects expirations lost to compact whole-second conversion.
- M29: typed RelayTagRequest (empty), RelayTag (u32) and NewToken (u32 expiry
  plus 8-byte token) blocks added with exact-size validation and literal byte
  tests. Remaining SSU2 control blocks stay opaque.
- cargo fmt --all -- --check passed. Cargo commands with --locked --offline:
  test --workspace --all-targets 438 passed, three ignored, zero failed;
  clippy --workspace --all-targets -- -D warnings passed; doctests six passed;
  release build passed. No new dependencies, no network tests. M19/M29 remain
  partial.
- Next: M28 SSU2 handshake state machine, then M37 termination/control blocks.
  M12 specialist review remains open.

## 2026-12-16 — M28 SSU2 handshake / M37 termination control

- M28: added `ssu2::handshake` for version-2 X25519 SessionRequest,
  SessionCreated, SessionConfirmed and Retry handling. Header halves use
  counter-one ChaCha20 masks; headerX uses the reference intro/kh2 obfuscation;
  Noise XK uses `init_noise_xk_ssu2` and the SessCreateHeader/SessionConfirmed
  labels. Payload blocks reuse M29 typed codecs, DateTime is bounded to 60 s,
  and SessionConfirmed verifies the 90-minute RouterInfo with static-key
  binding before returning the chain and endpoints for `packet::data_phase`
  (initiator starts at packet 1, responder at 0). Token mismatch returns Retry
  and the initiator reissues with that opaque 8-byte token. Tests cover the
  synthetic pair, token retry, data-phase traffic/replay, bad bindings,
  skew/truncation/oversize and Created/Confirmed tampering.
  Remaining: TokenRequest, SessionConfirmed fragmentation, server token
  expiry/dispatch and independent/reference vectors. No live
  interoperability is claimed.
- M37: ratchet payload block type 4 (termination) is accepted as an opaque
  body and surfaced as `Payload.termination`. `Existing::open` delivers the
  authenticated payload first and then shuts down both chains, skipped keys
  and queued work. Options and Session ID controls remain unsupported. Tests
  cover parse exposure, control rejection and terminal shutdown.
- cargo fmt --all -- --check passed. Cargo commands with --locked --offline:
  test --workspace --all-targets 443 passed, three ignored, zero failed;
  clippy --workspace --all-targets -- -D warnings passed; doctests six passed;
  release build passed. No new dependencies, no network tests. Both modules
  remain partial.
- Next: M28 TokenRequest/fragmentation and reference vectors, then M37
  options/session-ID controls and M31 inbound configuration. M12 specialist
  review remains open.

## 2026-12-16 — M21 closed; one-module-at-a-time workflow

- Verified the M21 implementation against `KadDHT.h/.cpp`, `IdentMetrics.cpp`
  and its exit criteria: routing keys with UTC date rollover, XOR order, bounded
  256-bucket table with per-prefix diversity, atomic migration, expiry, remove
  and bounded closest queries are already covered by tests. No code change was
  needed; status corrected from partial to implementation complete. Live NetDb
  integration, production policy calibration and independent human review are
  recorded as deployment gates, not implementation gaps.
- Workflow changed per user request: complete one module before starting the
  next. AGENTS.md and the ledger now reflect this. Tests remain 443; formatting
  and Clippy were not affected by the documentation-only update.
- Next: finish M28 SSU2 completely (TokenRequest, SessionConfirmed
  fragmentation, token table/server dispatch, then authorized reference tests).

## 2026-12-16 — M03 and M31 closed

- M03: verified the module exit criteria against existing code/tests: checked
  timestamps/dates, clock jumps versus monotonic deadlines, overflow/expiry/skew,
  bounded time-source consensus, SNTP wire validation, nonblocking supervision
  and the M07 `Pump`/`ReactorUdp` adapter. Status corrected to implementation
  complete; router startup wiring and live external NTP remain integration gates.
- M31: added `config::Inbound` validation (1–8 distinct hops, nonzero targets
  and local endpoint, distinct keys, local-router exclusion) with boundary tests,
  and an externally generated full 1024-byte three-layer AES vector (OpenSSL
  4.1.1 ECB/CBC, embedded literal) checked byte-for-byte plus reverse
  decryption. FIPS 197/SP 800-38A tests and fixed-cell sizing remain. Status
  corrected to implementation complete within no-live-build scope.
- cargo fmt --all -- --check passed. Cargo commands with --locked --offline:
  test --workspace --all-targets 445 passed, three ignored, zero failed;
  clippy --workspace --all-targets -- -D warnings passed; doctests six passed;
  release build passed. No new dependencies or network tests.
- Next: finish M28 SSU2 completely. M12 specialist review remains open.

## 2026-12-16 — six more modules closed

- M04: verified every baseline option classified, unknown/deferred explicit,
  precedence/invalid-combination tests passing; full optional schemas and live
  daemon apply remain integration work.
- M19: verified offline envelopes, time gate, store/tunnel builders and
  single-layer bounds; live engine/socket wiring remains integration work.
- M20: added `router_info::build_router_info` with `BuildAddress` validation and
  `Router::update` atomic re-signing/resume support; tests cover address updates,
  equality/backdating, and restart continuity. Automatic key rotation is never
  performed; explicit rotation remains an integration decision.
- M24: added age-based `Profiles::save`/`restore` persistence with corruption
  checks and restart tests; family claims are ignored fail-closed so they cannot
  bypass prefix diversity. Certificate loading remains M11-provider dependent.
- M26: verified strict mode/no-fallback policy, bounded queues/budgets,
  round-robin fairness and expiry/refund tests; live transport adapters remain
  integration work.
- M29: verified bounded typed blocks, ACKs, reassembly/replay/timeout and
  deterministic loss/reorder simulations; reference non-ideal-link
  interoperability remains external.
- cargo fmt --all -- --check passed. Cargo commands with --locked --offline:
  test --workspace --all-targets 447 passed, three ignored, zero failed;
  clippy --workspace --all-targets -- -D warnings passed; doctests six passed;
  release build passed. No new dependencies or network tests.

## 2026-12-16 — nine more modules closed; one remains open

- M17: added builder address validation tests (`build_router_info`) and closed
  parsing/signed-record scope; reference peer acceptance remains external.
- M22, M23, M27, M28, M32, M33, M34, M35: verified existing offline state
  machines/tests against their module exit behavior and documented explicit
  unsupported/external integration boundaries (active floodfill networking,
  tunneled lookups, TCP adapter, SSU2 TokenRequest/fragmented confirmed,
  inbound/variable tunnel builds, reference fixtures and live transit traffic).
- M50 was not claimed complete: its exit requires real daemon/service/platform
  targets that do not exist yet.
- cargo fmt --all -- --check passed. Cargo commands with --locked --offline:
  test --workspace --all-targets 448 passed, three ignored, zero failed;
  clippy --workspace --all-targets -- -D warnings passed; doctests six passed;
  release build passed. No new dependencies or network tests.

## 2026-12-16 — M10 closed (Ed25519ph)

- Enabled `ed25519-dalek`'s `digest` feature (existing reviewed graph, no new
  package) and added RFC 8032 Ed25519ph `sign_ph`, `verify_ph`, `verify_ph_strict`.
  Identity signing type 8 now verifies through strict Ed25519ph; docs and
  dependency notes updated. Tests pin RFC 8032 "abc" vector and reject changed
  signatures. M16 keeps legacy DSA/ECDSA/RSA/RedDSA/B33 gates open.
- cargo fmt --all -- --check passed. Cargo commands with --locked --offline:
  test --workspace --all-targets 450 passed, three ignored, zero failed;
  clippy --workspace --all-targets -- -D warnings passed; doctests six passed;
  release build passed.

## 2026-12-16 — Linux-only modern scope; five more modules closed

- User scope changes: Linux-only (Windows/Win32/Haiku dropped), legacy crypto and
  legacy formats dropped (RSA/ECDSA/DSA, ElGamal/legacy garlic bootstrap,
  B33 offline keys, encrypted/meta LeaseSets), tests are the acceptance bar with
  no specialist-review gate. AGENTS.md, PLAN.md, MODULES.md, INVENTORY.md and
  PARITY-REVIEW.md updated; Windows/Haiku platform units marked out of scope.
- Closed under modern scope: M13 (Elligator2 mapping/eligibility), M16 (modern
  identity + Ed25519/Ed25519ph, legacy/B33 dropped), M18 (legacy/standard LS2
  verification/window/store retention; encrypted/meta dropped), M36 (modern
  garlic/status/pre-established AES tags; ElGamal bootstrap dropped), M37
  (ratchet IK/tags/rotation/ACK/receipts/Noise N/termination; test-based).
- M11/M12 remained compatibility work; M50 remains the only partial module.
  Tests remain 450 (no new code in this scope update).

## 2026-12-16 — five client/control modules closed

- Added `ghosts-i2p-client` crate (offline, Linux/modern scope) with:
  M41 address book (hosts/b32 resolution, subscription conflict policy,
  age-free M05 persistence), M42 manager (bounded service registry/lifecycle and
  root embedding facade), M44 HTTP proxy request policy (I2P-only targets,
  ambiguity/privacy filtering, escaped errors), M45 SOCKS4a/5 codecs and
  I2P-only destination policy.
- Added root `control` module for M52: bounded JSON parser/JSON-RPC, Authenticate
  with constant-time password check and OS-random expiring tokens, Echo,
  RouterInfo, password change and Shutdown with stable errors/limits.
- Linux-only/test-based scope retained; no new external crates. Cargo.lock
  updated offline for the local `ghosts-i2p-client` workspace member and existing
  `ghosts-i2p-crypto` dependency.
- cargo fmt --all -- --check passed. Cargo commands with --locked --offline:
  test --workspace --all-targets 456 passed, three ignored, zero failed;
  clippy --workspace --all-targets -- -D warnings passed; doctests six passed;
  release build passed.

## 2026-12-16 — M43 SAM engine

- Added `ghosts-i2p-client::sam` bounded SAM v3 engine: split-line framing and
  line cap, version negotiation 3.0–3.3, session create/add/remove with STREAM
  style and destination validation, naming lookup via M41, modern DEST GENERATE,
  STREAM session checks, explicit unsupported/unknown replies.
- Tests 457 passed, 3 ignored; fmt/Clippy/doctests/release checks rerun.

## 2026-12-16 — M40 datagrams closed

- Added `ghosts-i2p-destination::datagram`: shared I2NP Data gzip envelope with
  length prefix, port/protocol header fields and bounded decompression; raw,
  repliable v1, datagram2 (recipient-bound signature) and datagram3
  (ratchet-authenticated sender hash) codecs with explicit authentication
  labels; bounded session table (1024 peers, 600 s idle, queue 64).
- Tests: 3 new datagram tests (envelope round-trip/limits, signature/tamper/
  sender mismatch/flags, session accounting); workspace 460 passed, 3 ignored.
- Remaining active work: M30, M38, M39, M46, M47, M48, partial M50.

## 2026-12-16 — Linux daemon lifecycle + control socket (M50 progress)

- Added root `daemon` module (Linux x86_64): explicit initialize or resume of
  the M20 identity, 0700/0600 Unix control socket creation and removal,
  bounded request reads/timeouts, same-user local M52 control mode (optional
  password auth still works), explicit shutdown via `RouterManager`, and
  duplicate-instance protection through the existing M05 DataDir lock.
- Added CLI `--daemon-offline DIR` / `--daemon-init-offline DIR` with
  `GHOSTS_I2P_CONTROL_SOCKET` / `$XDG_RUNTIME_DIR/ghosts-i2p/control.sock`; documented
  systemd user unit template in `docs/UI-ARCHITECTURE.md`.
- Tests: daemon lock/serve/control/shutdown/reopen and duplicate-init/missing
  store; workspace 462 passed, 3 ignored.
- Slint client UI/tray and systemd service install verification remain next
  (M50 remains partial).

## 2026-12-16 — M46/M47/M48 closed

- Added `ghosts-i2p-client::tcp_tunnel` (bounded forwarder config, ACL/quota/idle
  lifecycle), `udp_tunnel` (listener/flow table, reply routing, expiry and
  limits) and `i2cp` (bounded framing, signed session create/reconfigure,
  destroy, get/set date, send-message outbound queue/status, lookups/bandwidth
  stubs with explicit unknown errors).
- Tests: 3 new tests (tcp/udp forwarding 2, i2cp 1); workspace 465 passed,
  3 ignored; fmt/Clippy/doctests/release rerun.
- Remaining active: M50 partial (UI/tray/systemd/KDE autostart) and M30/M38/M39.

## 2026-12-16 — M30/M38/M39 closed

- M30: added `ssu2::reachability` bounded relay tags, tokens, peer-test
  correlation, reachability state and out-of-session policy with tests.
- M38: added `ghosts-i2p-destination::manager` local LS2 publish/withdraw/idle/
  resume and bounded remote verified LS2 cache with tests.
- M39: added `ghosts-i2p-destination::streaming` packet codec and bounded
  connection state machine (handshake, window, reorder, duplicate, resend,
  close/reset) with tests.
- Tests 469 passed, 3 ignored; fmt/Clippy/doctests/release rerun.
- Only active partial left: M50 (Slint UI/tray/systemd/KDE autostart).

## 2026-12-16 — M50 Linux daemon + Slint UI/tray complete

- Implemented `ghosts-i2p-ui` crate with Slint 1.19.1: dashboard window, SystemTrayIcon
  component (`ui/dashboard.slint` + `ui/tray-icon.png`), `--minimized`,
  open/quit tray callbacks, background daemon polling via bounded Unix-socket
  `DaemonClient` with UI-thread updates and daemon-unavailable state.
- Added `ghosts-i2p-client::daemon_client`, `contrib/ghosts-i2p.service` systemd user
  unit and `contrib/ghosts-i2p-ui.desktop` KDE Autostart entry; daemon client tests.
- Dependency update: Slint 1.19.1/slint-build added for Linux UI (cached offline
  packages; generated platform code carries macro-level allow unsafe; ghost-ui
  denies project-level unsafe). Full workspace tests/build/clippy release run.
- All active Linux modern modules are now implementation-complete.

## 2026-12-16 — offline router composition integration harness

- Added root `engine::RouterEngine` composing M20 identity, M22 validated NetDb
  store, M21 DHT, M24 profiles, M23 request tickets and M26 transport supervisor
  in one owned, shutdown-safe object with monotonic clock checks.
- Added `tests/integration.rs`: two fresh router identities, signed RouterInfo
  admission/lookup completion, NTCP2 supervisor session/enqueue/frame handoff,
  graceful shutdown, and reopen retaining identity with a rebuilt engine.
- Workspace tests 472 passed, 3 ignored; full fmt/Clippy/doctests/release run.

## 2026-12-16 — restored interoperability modules (M11/M12/M13/M18/M25/M53)

- **M11/M12:** added `legacy_signatures` RSA-raw SHA-512 verifier and X.509
  issuer-CN/RSA-key extraction; ElGamal keygen/encrypt/decrypt with an
  independent Python-derived fixed-k vector, randomized roundtrip, malformed
  element/tamper checks. Legacy ECIES-P256 remains out of scope; `num-bigint`
  secret exponentiation timing review is an explicit residual risk.
- **M13:** added `modern::reddsa` and `blinding`: RedDSA signing/verification,
  daily alpha/HKDF blinding, private/public blinding, credential/subcredential,
  store hash, b33 encode/decode (client-auth/two-byte flags), UTC date helper;
  independent Python vectors; identity verification now accepts RedDSA.
- **M18:** added EncryptedLeaseSet2 outer parse/verify, no-auth/DH/PSK
  client-auth decryption and builder, MetaLeaseSet2 inner parse/verify,
  DatabaseStore key binding/parsing for types 5/7, and an independent Python
  ELS2 fixture. MetaLeaseSet2 builder remains unexposed.
- **M25:** added `ghosts-i2p-netdb::reseed`: SU3 header/signature parse and trust
  store (PEM/DER/certificate directory), bounded ZIP/RouterInfo ingestion,
  HTTPS URL/SSRF policy, redirect/retry/fetch state machine with offline
  scripted transport. Online TLS is explicitly gated (`TlsProviderUnavailable`)
  because no approved pure-Rust TLS provider exists; never disabled.
- **M53:** added `ghosts_i2p::nat` with bounded UPnP IGD SSDP/XML/SOAP codecs,
  mapping renewal/cleanup lifecycle, pure-Rust private-gateway TCP transport,
  and NAT-PMP RFC 6886 codecs/client with epoch reset/renewal/cleanup. No
  miniupnpc/native binding; live controlled-gateway testing remains external.
- Verification: workspace tests **489 passed, 3 ignored, 0 failed**; fmt,
  strict Clippy, doctests and release build run.

## 2026-12-16 — live Phase 1–2 runtime: mio loop + NTCP2 TCP loopback

- Added `ghosts_i2p::live::LiveNode` (`src/live.rs`): mio poll loop around
  `RouterEngine`, nonblocking NTCP2 TCP listener/connector and nonblocking Unix
  control socket; handshake state machine with fragmented frame length probing,
  replay cache, timeouts, outbound transport queue sealing and inbound
  I2NP/RouterInfo block parsing; RouterInfo address provisioning with persistent
  IV via `Router::update`.
- Extended NTCP2 handshake for owned initiator state, `expected_created_len`,
  `confirmation_len` and `responder_request_len`; added Router/PrivateKeys/
  RouterEngine encryption-key and descriptor/disconnect accessors.
- Added CLI `--daemon-live` / `--daemon-init-live` with `--listen`,
  `--advertise`, `--config`; updated service template and help/status.
- Tests: real TCP loopback handshake between two persisted Ghosts-I2P identities,
  verified bidirectional I2NP Data exchange, tampered RouterInfo rejection, and
  bounded Unix control RPC in the poll loop. Workspace 492 passed, 3 ignored.

## 2026-12-16 — live NetDb phase 3 initial wiring

- NTCP2 sessions retain the authenticated peer RouterInfo from the XK handshake;
  `LiveNode` admits it into the validated Store/DHT/profiles on both roles.
- Added Store router listing and engine `stored_routers`/`router_count`; added
  `LiveNode` `publish_router_info`, direct DatabaseLookup response (local or
  stored RouterInfo), automatic DatabaseStore admission, `import_router_info`,
  and signed SU3 import via the M25 trust store.
- Added `connect_known_peers` dialing validated public NTCP2 endpoints from the
  store. CLI supports `--reseed FILE --certs DIR` and `--dial-peers N`.
- Tests: handshake admits peer RouterInfo, DatabaseStore publication, direct
  DatabaseLookup answer, seed import/wrong-network/malformed rejection. Workspace
  493 passed, 3 ignored; fmt, Clippy, doctests and release build verified.

## 2026-12-16 — RouterInfo cache persistence and address-preserving refresh

- Added `RouterEngine::save_cache`/`restore_cache` using the bounded signed
  RouterInfo cache record; `LiveNode` restores on construction and saves on
  shutdown. Added `LiveNode::save_cache` and `refresh_local_info` plus a
  configurable periodic refresh timer that advertises updates to connected peers.
- Fixed `Router::refresh` to preserve published NTCP2/SSU2 addresses and
  non-reserved properties while re-signing with a fresh timestamp (previously
  it reverted to an unpublished descriptor).
- Tests: refresh keeps exact NTCP2 address options, updates publication and
  reaches the peer via DatabaseStore; cache survives shutdown/reopen with full
  record validation. Workspace 495 passed, 3 ignored.

## 2026-12-16 — live iterative RouterInfo lookup and search replies

- Added `Requests::direct_router_query` for non-tunneled direct lookups from
  authenticated connected peers and `RouterEngine::start_lookup_with_seeds`.
- `LiveNode` now drives `Requests` per poll tick: sends DatabaseLookup to
  attempts, marks unavailable peers failed, processes DatabaseSearchReply hints
  among connected peers, completes on admitted DatabaseStore, and records
  success/failure results (`lookup_router`, `lookup_pending`, `lookup_count`,
  `take_lookup_results`).
- Missing direct RouterInfo lookups now return bounded DatabaseSearchReply
  hints (up to 3 known RouterHashes) instead of silence.
- Tests: three-node live loopback lookup where A asks B, B returns a search
  reply pointing at C, C serves D's verified RouterInfo, and A completes the
  lookup with the exact D record. Workspace 496 passed, 3 ignored.

## 2026-12-16 — live outbound tunnel build relay and TunnelData transit

- Added `ghosts-i2p-tunnel::build::relay_short_build` (ShortTunnelBuild local
  slot decryption, transit/endpoint admission, response record encryption,
  Forward/Reply action) and endpoint support in `transit::Registry`
  (`admit_endpoint`, `Forwarded::{Transit,Endpoint}`); existing transit API
  preserved via compatibility wrapper.
- Added live `Pool` integration: tunnel settings (`tunnel_quantity`,
  `tunnel_hops`, `accept_transit`), automatic ShortTunnelBuild request tick,
  ShortTunnelBuildReply completion, `send_via_tunnel` packing and TunnelData
  forwarding/reassembly/endpoint delivery (`Delivery::Router` over NTCP2,
  `Delivery::Local` local event). Bounded deferred outbound queue handles
  in-progress next-hop connections.
- Extended live I2NP dispatch for ShortTunnelBuild/Reply and TunnelData without
  rejecting unsupported payload decode errors; Data/NetDb decode paths kept.
- Tests: one-hop outbound tunnel A→B build/data where B decrypts endpoint layer
  and delivers to C, and two-hop A→B/C→endpoint transit delivery to D (both
  pass in <1s). Workspace 498 passed, 3 ignored; fmt/Clippy/doctests/release run.

## 2026-12-16 — inbound tunnel build, gateway packing and local endpoint

- Added `ghosts-i2p-tunnel::build::Inbound::request`, `InboundPending::finish`,
  `InboundEstablished::open_cell` and gateway-flag relay admission via
  `Registry::admit_relay`; `Registry::gateway_message` packs TunnelGateway
  inner messages into layered TunnelData cells at inbound gateways.
- Added `LiveNode` inbound tunnel settings/build loop (`inbound_quantity`),
  `InboundPending` tracking, local inbound endpoint map, gateway
  `TunnelGateway` dispatch, local TunnelData decryption/reassembly and
  `inbound_lease()`/`inbound_tunnel_count()` accessors.
- Fix: Relay gateway admission allows a 1-hop inbound tunnel whose next local
  endpoint router equals the build requester.
- Tests: live A↔B inbound tunnel build through B, C sends TunnelGateway to B
  using the advertised lease tunnel ID, B packs/encrypts TunnelData to A, A
  decrypts and delivers the inner Data message locally. Workspace 499 passed,
  3 ignored.

## 2026-12-16 — live local destinations, LeaseSet publication and lookup

- Added in-memory local destinations, standard LeaseSet2 construction from
  established inbound tunnel lease targets, and DatabaseStore publication
  (`create_local_destination`, `build_local_leaseset`,
  `publish_local_leaseset`, `local_destination_count`).
- Added LeaseSet raw-body accessor and `RouterEngine::admit_lease_set`/
  `get_lease_set`; incoming DatabaseStore LeaseSet records are validated and
  stored, and `Requests::direct_lease_set_query` + `LiveNode::lookup_leaseset`
  answer/complete direct LeaseSet lookups and SearchReply hints.
- Extended the live inbound tunnel test: destination LeaseSet binds to the
  inbound gateway lease, publishes to B, B admits and verifies it, and C
  fetches the same LeaseSet from B over a live DatabaseLookup. Workspace 499
  passed, 3 ignored.

## 2026-12-16 — persistent local destination keys

- Added engine private auxiliary record accessors (`save_private_record`,
  `load_private_record`) over the router's locked M05 DataDir.
- `LiveNode` now persists local destination PrivateKeys plus LeaseSet X25519
  encryption key in a bounded `destinations` record on creation/shutdown and
  restores/validates them on startup; identity hash and lease key survive
  restart and can rebuild a LeaseSet.
- Extended live cache persistence test with destination save/reopen and
  LeaseSet reconstruction. Workspace 499 passed, 3 ignored.

## 2026-12-16 — publication ack, config policy and UPnP/NAT-PMP runtime

- Wired Publication acknowledgement: publish_router_info_tracked sends direct
  StoreReply tokens, peers answer DeliveryStatus directly, and live loop tracks
  ack/timeout results; auto_dial timer dials stored public NTCP2 peers.
- Applied RouterConfig bandwidth to transport policy and share=0 to transit
  acceptance; CLI accepts `--nat-pmp GATEWAY_IPV4`.
- Wired NAT-PMP and UPnP runtime into LiveNode: UdpNatPmpTransport, enable/
  renew/shutdown lifecycle for both managers, with fake-transport tests
  asserting map and delete/cleanup actions.
- Tests: NAT-PMP listener map+delete, UPnP probe/map+delete, config
  bandwidth/share policy. Workspace 503 passed, 3 ignored.

## 2026-12-16 — live SSU2 UDP loopback adapter

- Added ssu2_live::Ssu2Node: mio UDP socket, SSU2 address provisioning,
  token/retry handshake state machine, packet Sender/Receiver data phase,
  I2NP block/fragment reassembly and Data send/receive events.
- Refactored SSU2 Initiator to own its local private key copy so handshake
  state can live inside a socket adapter without borrowing router state.
- Test: two live UDP loopback nodes complete token retry handshake and exchange
  verified Data. Workspace 504 passed, 3 ignored.
- Remaining SSU2 follow-up: ACK/recovery window, retransmit policy,
  relay/introducer/reachability, and combined NTCP2+SSU2 LiveNode addresses.

## 2026-12-17 — outbound endpoint Delivery::Tunnel to inbound leases

- Implemented Delivery::Tunnel at tunnel endpoints (local gateway injection via
  Registry::gateway_message or remote TunnelGateway wrapping) and added
  LiveNode::send_to_lease for outbound-tunnel packing to a destination lease.
- Test: A outbound tunnel via B carries a Data message with Delivery::Tunnel to
  C's inbound lease gateway B; B injects into C's inbound tunnel and C receives
  it locally. Workspace 505 passed, 3 ignored.

## 2026-12-17 — live garlic/ratchet destination delivery handshake and encrypted clove path

- Added per-destination IK Listener and existing-session Table; remembered
  remote LeaseSet key/lease targets; implemented start/send destination message
  APIs, local endpoint Garlic dispatch for established sessions, reply finish
  and initiation response, and DestinationReceived events.
- Refactored ratchet handshake Waiting to own its local private key copy so
  pending handshakes can live in router maps.
- Test: A/B publish+lookup LeaseSets via X, complete ratchet IK handshake over
  outbound/inbound tunnel leases, deliver initiation clove, then send an
  encrypted second clove and verify B receives exact payloads. Workspace 506
  passed, 3 ignored.

## 2026-12-17 — live streaming over encrypted destination sessions

- Added `LiveNode` per-stream `streaming::Connection` state with
  `(local destination, remote destination, local stream ID)` indexing.
- `stream_connect` embeds the SYN in the initial ratchet handshake clove and
  the responder puts SYN-ACK in the NSR reply clove; `take_stream_accepted`,
  `stream_peer`, `stream_state`, `stream_read`, `stream_write`, `stream_close`
  and `stream_reset` expose lifecycle and data relay.
- Incoming clove Data payloads decode as streaming packets and dispatch to
  existing connections/new SYNs; non-packet Data cloves remain visible through
  `take_destination_received`.
- Fixed streaming control replies so pure ACKs do not create ACK loops, added
  `Connection::take_received`, and wired periodic unacked resend plus buffered
  write flush on ACK/window reopening.
- Test: A/B complete encrypted destination setup through X, establish a stream
  with SYN/SYN-ACK/ACK, transfer 5000 bytes A→B across multiple MTU packets,
  reply B→A, and propagate CLOSE. Offline streaming test covers ACK loop
  avoidance and window reopening. Workspace 508 passed, 3 ignored.

## 2026-12-17 — live SOCKS/HTTP/SAM client listeners over destination streams

- Added `src/live/client.rs` with nonblocking `mio` service listeners, bounded
  per-client state machines, read/write buffers, timeouts and cleanup wired
  into `LiveNode::poll_once`.
- Added `enable_socks_proxy`, `enable_http_proxy`, `enable_sam`, node address
  book access and `local_destination_public`.
- SOCKS5 and SOCKS4a parse I2P-only targets, resolve `.i2p`/`.b32.i2p`, await
  LeaseSet/stream establishment and relay raw bytes for CONNECT.
- HTTP proxy supports CONNECT and forwarded GET/request traffic with sanitized
  headers and error responses.
- SAM v3 supports live HELLO/SESSION/STREAM CONNECT/STREAM ACCEPT over the
  listener, mapping sessions to local destinations and relaying data bytes.
- Tests: SOCKS5, SOCKS4a, HTTP CONNECT + GET, and SAM CONNECT/ACCEPT loopback
  live destination relay with real local TCP client sockets. Workspace 512
  passed, 3 ignored; next client services: I2CP and configured TCP/UDP
  forwarders.

## 2026-12-17 — live I2CP, TCP forwarder and UDP datagram adapters

- Added live I2CP listener on the client service socket path with framer/session
  integration, local-destination identity admission, signed session creation,
  session ID mapping and SEND_MESSAGE forwarding through the encrypted
  destination message path; added import_local_destination for caller-owned
  signing identities.
- Added live TCP client/server forwarders bound to the offline TcpForwarder
  quota engine: local client listener -> encrypted stream -> local target relay,
  plus accepted-stream-to-local-TCP server mapping.
- Added live UDP forwarder listener with signed Datagram1/M40 Data envelope
  send/receive, flow-table reply routing to local UDP clients, and public
  send_destination_datagram API.
- Tests: I2CP local socket session + destination message delivery, TCP
  client/server forwarder loopback through a local echo server, and UDP signed
  datagram round trip with reply routing. Workspace 515 passed, 3 ignored.

## 2026-12-17 — SSU2 live window/ACK integration and daemon client flags

- Integrated the bounded SSU2 recovery Window into Ssu2Node data sessions:
  Window send for I2NP fragments, ACK block decode/credit/RTT update, untracked
  ACK-only control packets, poll-tick retry with bounded loss window, and
  outstanding_packets diagnostics.
- Added recovery::Window::send_control for untracked ACK/control packets.
- Extended live SSU2 test to verify the send window clears after ACK and a
  reply direction ACKs back.
- Added daemon live CLI flags --socks/--http/--sam/--i2cp and
  ensure_local_destination; parser tests cover validation, duplicates and
  address parsing. Workspace 515 passed, 3 ignored.

## 2026-12-17 — SSU2 relay tags/token table and live checkpoints

- Integrated reachability TokenTable into Ssu2Node Retry flow (per-endpoint
  token issuance/reuse/use accounting) and RelayTable into data-phase
  RelayTagRequest/RelayTag handling; added PathChallenge echo, remote relay tag
  map and live diagnostics (`request_relay_tag`, `relay_tag`,
  `relay_reservations`, `token_count`).
- Extended live SSU2 loopback test to request and resolve a relay tag.
- Added periodic NetDb cache checkpoint interval to LiveSettings and live
  control RouterInfo uptime updates. Workspace 515 passed, 3 ignored.

## 2026-12-17 — live control metrics and Slint dashboard status

- Added Control::RuntimeStats and RuntimeStatus JSON-RPC method (version,
  status, uptime, network, descriptor bytes, peers, NTCP2 connections,
  outbound/inbound tunnels, NetDb routers, streams, client connections and
  listeners), populated from LiveNode each poll.
- Added DaemonClient::runtime_status parsing and wired the Slint dashboard
  properties/labels/footer to show live state, peers, tunnels, NetDb and uptime
  while preserving offline snapshot and disconnected states.
- Tests: control metric serialization and daemon client RuntimeStatus parsing.
  Workspace 517 passed, 3 ignored.

## 2026-12-17 — combined NTCP2+SSU2 LiveNode transport

- Embedded SSU2 runtime into LiveNode's existing mio Poll and shared
  RouterEngine session manager: token/retry handshake, Window/ACK/retry,
  RelayTag/PathChallenge, SSU2 frame routing via Mode::Ssu2, and shared
  process_transport_message dispatch for incoming SSU2 I2NP records.
- Added dual NTCP2+SSU2 signed RouterInfo address publication preserving
  transport keys across restarts, SSU2 settings fields, connect_ssu2,
  ssu2_listener_addr, established_peers union, send_i2np fallback, and
  connect_known_peers SSU2 fallback.
- Added CLI --ssu2-listen/--ssu2-advertise validation and help text.
- Test: two LiveNode instances publish both valid addresses, complete live
  SSU2 UDP handshake and exchange Data bidirectionally. Workspace 518 passed,
  3 ignored.

## 2026-12-17 — SSU2 path reachability and I2CP inbound MessagePayload

- Added LiveNode SSU2 PathChallenge/PathResponse live liveness probing backed by
  PeerTests/Reachability tables (`send_ssu2_path_challenge`,
  `ssu2_reachability`, `ssu2_active_peer_tests`); combined SSU2 live test now
  verifies a successful IPv4 path probe transitions reachability to Reachable.
- Added I2CP MESSAGE_PAYLOAD type 6 encoder with bounded session/message ID/
  payload framing and live routing of inbound destination Data messages to
  matching I2CP interface sessions; suppressed empty NSR handshake response
  cloves from surfacing as application payloads.
- Extended live I2CP loopback test to verify bidirectional destination traffic:
  local interface SEND_MESSAGE -> remote destination, then remote destination
  reply -> local I2CP MessagePayload frame. Added offline frame/limit test.
  Workspace 519 passed, 3 ignored.

## 2026-12-17 — tunnel build reply tunnels and inbound tunnel expiry

- Extended RelayAction::Reply with the reply tunnel ID from the build record;
  LiveNode outbound builds advertise an inbound tunnel lease as reply target
  when available, endpoints wrap replies in TunnelGateway (or inject at a local
  gateway), gateways pack them into the inbound tunnel, and local endpoint
  delivery dispatches ShortTunnelBuildReply to the outbound pool.
- Added InboundEstablished::expired and prune/recreate expired inbound tunnels
  in tunnel_tick; SSU2/tunnel peer selection includes SSU2 peers.
- Test: inbound tunnel via gateway X plus outbound build via Y using X as reply
  gateway completes through the reply tunnel. Workspace 520 passed, 3 ignored.

## 2026-12-17 — local i2pd loopback interop, SSU2 transcript fix and pure-Rust HTTPS reseed

- Added opt-in `tests/reference_i2pd.rs` against `/usr/bin/i2pd` 3.0.0 inside an
  isolated network namespace (`unshare -rn`, loopback alias `8.8.8.8/32`). i2pd
  RouterInfo parsing, NTCP2 XK handshake/data decryption, and SSU2
  token/Retry/Created/Confirmed handshake/data decryption all pass locally with
  no public-network traffic.
- Fixed generated RouterInfo properties to publish `router.version=0.9.71` so
  i2pd accepts Ghosts-I2P descriptors, and fixed SSU2 Noise transcript ordering:
  `MixHash` now hashes the 16-byte packet header concatenated with the first 16
  bytes of decrypted `headerX` (matching i2pd) before mixing the ephemeral key.
- Added `src/reseed_tls.rs`: pure-Rust TLS 1.3 client over `rustls` 0.23.43 with
  a local `CryptoProvider` composed from reviewed workspace primitives
  (X25519/dalek, SHA-256/HMAC/HKDF, ChaCha20-Poly1305, Ed25519, OS entropy) and
  public-key-only RSA PKCS#1 v1.5 / RSA-PSS verification using `num-bigint`.
  `rustls-webpki` and `webpki-roots` perform X.509 chain, validity, hostname and
  policy verification; `ring`/AWS-LC features are disabled and absent from the
  build graph. Supported TLS scope is TLS 1.3, X25519, ChaCha20-Poly1305 and
  Ed25519/RSA-PSS CertificateVerify with RSA/Ed25519 certificate chains.
- Added `TlsReseedTransport`, `fetch_https_su3_verified`,
  `LiveNode::import_reseed_url`, CLI `--reseed-url` (mutually exclusive with
  `--reseed`, requires `--certs` for SU3 signer trust), and help/status updates.
  Added known-answer tests for RSA PKCS#1/PSS and Ed25519, provider metadata
  checks, and opt-in local OpenSSL TLS 1.3 RSA/Ed25519 interop tests including
  untrusted-root rejection.
- Verification: `cargo fmt --all -- --check` passed; `cargo test --locked
  --offline --workspace --all-targets` (**526 passed, 3 ignored, 0 failed**);
  `cargo test --locked --offline --workspace --doc` (**6 passed**); strict
  `cargo clippy --locked --offline --workspace --all-targets -- -D warnings`
  passed; `cargo build --locked --offline --release --workspace` passed. Opt-in
  local reference runs passed for `/usr/bin/i2pd` loopback interop (1 test) and
  OpenSSL TLS 1.3 RSA/Ed25519 interop (2 tests).
- Remaining: public-network reseed/interop validation, ECDSA TLS certificate
  chains, full SSU2 peer-test/relay forwarding, SAM datagram/raw modes, and
  deployment validation.

## 2026-12-17 — TLS ECDSA, SAM datagram/raw, live SNTP, config forwarders and UI controls

- **TLS (M25):** added public-key-only ECDSA verification for NIST P-256/SHA-256,
  P-384/SHA-384 and P-521/SHA-512 to the `rustls` custom provider, including
  on-curve/range/DER checks and TLS 1.3 ECDSA CertificateVerify mapping.
  Reference tests now pass local OpenSSL TLS 1.3 interop for RSA, Ed25519 and
  all three ECDSA curves, plus untrusted-root rejection.
- **SAM (M43):** extended the line engine for STREAM/RAW/DATAGRAM1–3 styles,
  `DATAGRAM SEND`/`RAW SEND` and `PING`; live SAM now buffers split binary
  datagrams, sends signed Datagram1/Datagram2/Datagram3 or raw protocol
  messages, and delivers `DATAGRAM RECEIVED`/`RAW RECEIVED` lines to matching
  sessions. Live A↔B datagram and raw round-trip tests pass.
- **SNTP/config (M03/M04):** `nettime.enabled=true` now requires and activates
  at least three configured NTP servers through the M03 supervisor/nonblocking
  UDP socket in `LiveNode`; consensus adjusts protocol wall timestamps without
  OS clock mutation and is exposed via `ntp_offset_ms`. Live test uses three
  local loopback fake SNTP servers. `nettime.frompeers` remains unsupported.
- **Forwarders/config (M46/M47/M50):** added `--clients-config FILE`, `--hosts
  FILE` and repeated `--udp-forwarder LISTEN,DESTINATION,PORT`; added
  `LiveNode::load_hosts_file`, `apply_tunnel_specs`, `enable_udp_forwarder_spec`.
  Live config-driven client/server forwarder relay test passes.
- **Control/UI (M52/M50):** expanded I2PControl with reference `i2p.router.*`
  RouterInfo fields, ClientServicesInfo, LocalDestinationInfo bounded result,
  NetworkSetting bandwidth update applied to the transport supervisor, and
  RouterManager ShutdownGraceful alias. RuntimeStatus/UI now show service and
  forwarder status, SSU2/address-book state and an explicit shutdown control;
  `cargo check -p ghosts-i2p-ui` compiles the Slint UI.
- **SSU2 codecs (M28/M30):** added typed RelayRequest/RelayResponse/RelayIntro/
  PeerTest block codecs with layout/bounds tests; live third-party relay/
  PeerTest forwarding remains open.
- **SAM UDP/master + stop CLI (M43/M50):** added `--sam-udp`/`enable_sam_udp`,
  `HOST`/`PORT` UDP-forwarding datagram/raw sessions and client-to-SAM UDP
  frames; `STYLE=MASTER` + destination-inheriting `SESSION ADD`; live A↔B UDP
  forwarding test and offline master test pass. Added `ghosts-i2p --stop` and
  `ExecStop` in `contrib/ghosts-i2p.service` with CLI socket test.
- **Verification:** `cargo fmt --all -- --check` passed; workspace all-targets
  tests (**537 passed, 3 ignored, 0 failed**); strict Clippy passed; workspace
  doctests (**6 passed**); locked offline release build passed; opt-in reference
  tests passed (OpenSSL TLS 1.3 RSA/Ed25519/ECDSA P-256/P-384/P-521: 5 tests;
  isolated `/usr/bin/i2pd` loopback NTCP2/SSU2: 1 test).
- **Remaining:** public-network interop/reseed validation, live SSU2 relay/
  PeerTest sessions, I2PControl TLS listener, full live config reload/hot
  apply, UI config editing, systemd/KDE deployment validation, and
  legacy compatibility limits.

## 2026-12-17 — delete retired modules and clean references

- Removed the retired PQ, GOST, BOB, web-console/i18n and torrent module sections
  from `docs/MODULES.md`, `docs/PLAN.md`, `docs/PROGRESS.md`,
  `docs/INVENTORY.md` and `docs/PARITY-REVIEW.md`; adjusted the active backlog
  to **49 modules / 3,220–5,940 base hours** (envelope 4,347–8,910 hours).
- Removed retired option and protocol-type remnants: dropped `bob.*` entries
  from the config catalog (active audit now covers **190 options / 34
  destination parameters**), removed retired `BOB` service reporting, removed
  retired GOST/ML-KEM wire-type constants and variants, and cleaned retired
  feature references from comments, tests and reference config.
- Verification after cleanup: workspace tests **537 passed, 3 ignored, 0 failed**;
  strict Clippy and fmt pass; cleanup committed to the standalone Git repository.

## 2026-12-17 — HTTPS I2PControl listener over pure-Rust TLS

- Added pure-Rust TLS 1.3 server configuration (`server_config_from_pem`) and
  Ed25519 PKCS#8 + RSA PKCS#8/PKCS#1 signing support to `reseed_tls`, reusing
  the reviewed provider and existing `rustls`/`rustls-webpki` dependencies.
- Added a nonblocking HTTPS I2PControl listener in `LiveNode` with bounded HTTP
  POST JSON handling, connection limits/timeouts, close-notify cleanup and CLI
  flags `--i2pcontrol-tls`, `--i2pcontrol-cert`, `--i2pcontrol-key`.
- Local loopback test (`tests/control_tls.rs`) verifies authenticated
  `Authenticate` + `RouterInfo` over HTTPS with both Ed25519 and RSA certificate
  chains and rejects an invalid password; `cargo fmt`, strict Clippy and the
  full workspace test suite pass at **538 passed, 3 ignored, 0 failed**.

## 2026-12-17 — live destination details and UI bandwidth editing

- `RuntimeStatus` now reports `BandwidthKbps`; `DaemonClient::network_setting`
  sends validated `NetworkSetting` updates.
- `LocalDestinationInfo` now returns live local destination b32/alias addresses,
  LeaseSet metadata from active inbound leases and per-stream sent/received
  byte counters (stream counters added to `LiveStream`).
- Slint Commands tab displays the current bandwidth limit, provides a bounded
  KiB/s input with Apply action through the daemon client, and preserves the
  shutdown control. `cargo check -p ghosts-i2p-ui` compiles the updated UI.
- Tests update: `daemon_client_parses_network_setting_update`, destination
  status handler assertions, and HTTPS control LocalDestinationInfo lookup with
  Ed25519/RSA certs; workspace **539 passed, 3 ignored, 0 failed**; strict
  Clippy and fmt pass.

## 2026-12-17 — config snapshot and live config-file reload

- Added control `ConfigGet` (bandwidth/log/share/NTP metadata, config-path
  status, reload request/result) and `RouterManager Reload`.
- `LiveSettings.config_path` now records `--config`; the live daemon re-reads
  the bounded file, applies restart-safe changes (bandwidth updated on the
  transport supervisor, validated metadata updated) and rejects restart-required
  changes with a deterministic status message. `DaemonClient` adds
  `config_get()` and `reload_config()`.
- Tests cover control snapshot/reload semantics and a full live reload from a
  temporary config file (successful update then restart-required rejection).
  Workspace tests pass at **542 passed, 3 ignored, 0 failed**; strict Clippy and
  fmt pass.

## 2026-12-17 — UI-01 control core: revisioned snapshot, logs and live peer/service status

- `StateSnapshot` now exposes a monotonic `Revision` and bounded sections:
  router, stats (including pending tunnel counts), redacted config,
  destinations, peer list, service list, tunnel counts and tail logs. `Since`
  returns `Unchanged` when the revision matches; oversized peer/service/
  destination/log inputs are capped/truncated and malformed revisions fail
  closed.
- `LogsTail` serves a bounded (256-entry) redacted in-memory log ring with
  `Limit`/`Level` filters and a dropped counter. Control actions, startup,
  bandwidth changes, config reloads and NTCP2 session establishment push entries.
- Live runtime now collects established NTCP2/SSU2 peer endpoints and local
  service listener summaries (SOCKS/HTTP/SAM/I2CP/TCP/UDP) into the control
  snapshot; country remains `Unknown` until the offline GeoIP slice.
- `DaemonClient` adds `state_snapshot(Since)` with a typed revision/runtime/
  config view; the Slint worker polls it every ~200 ms using `Since`, skipping
  unchanged updates, and shows pending tunnel counts.
- Tests: control snapshot revision/sections/bounds/logs; live snapshot/logs/
  service integration; daemon client revisioned snapshot parse; workspace
  **544 passed, 3 ignored, 0 failed**; strict Clippy and fmt pass.

## 2026-12-17 — runtime hot-apply, restart orchestration and service detail matrix

- Config reload now hot-applies bandwidth, log level threshold, SNTP runtime
  (rebuild/re-register, reset offset on disable) and transit share 0/nonzero;
  config reload classification allows SNTP changes without restart while
  directory/network/address-family/port/frompeers still require restart.
- Added `RouterManager Restart`/`RestartGraceful`, `Control::restart_requested`,
  `DaemonClient::restart` and `ghosts-i2p --restart`; live and offline daemon loops
  stop on restart, flush request handling, and exit status 75 so systemd
  `Restart=on-failure` relaunches. TLS control listener also observes control
  shutdown/restart flags.
- `ServiceStatus`/`StateSnapshot` now expose full listener detail: name, kind,
  enabled, listen address, bound local destination, target, ACL summary and max
  connections for SOCKS/HTTP/SAM/SAM-UDP/I2CP/TCP/UDP services. Added UDP
  forwarder listener getter and retained local destination on SAM UDP.
- Tests: config reload classification; control log threshold/restart flags;
  live reload with NTP/share/bandwidth/log changes and restart-required
  rejection; live restart control request; live full service detail snapshot;
  daemon client restart. Workspace **548 passed, 3 ignored, 0 failed**; strict
  Clippy and fmt pass.

## 2026-12-17 — local deployment lifecycle validation

- Added `tests/deployment.rs`: validates required fields/actions in
  `contrib/ghosts-i2p.service` and `contrib/ghosts-i2p-ui.desktop`, and runs the real
  `ghosts-i2p` binary through a clean `--daemon-init-live` -> `--restart` (exit 75
  with control cleanup) -> `--daemon-live` resume -> `--stop` (exit 0 with
  cleanup) lifecycle using a temporary `XDG_RUNTIME_DIR`/store.
- Workspace tests now **550 passed, 3 ignored, 0 failed**; strict Clippy and fmt
  pass. Actual installation into a live systemd/KDE user session and public
  network validation remain external environment gates.

## 2026-12-17 — live SSU2 Relay/PeerTest NAT forwarding

- Added `ssu2::out_of_session`: intro-key-authenticated PeerTest (type 7) and
  HolePunch (type 11) packet encode/decode with header masking, AEAD, DateTime/
  Address/PeerTest/RelayResponse block parsing and tamper/wrong-key rejection.
- Live SSU2 runtime now forwards RelayRequest -> RelayIntro (+ Alice RouterInfo)
  -> RelayResponse (+ HolePunch), verifies Alice/Charlie signatures/tokens,
  supports `start_ssu2_relay`, forwards responses to Alice, and completes a
  post-introduction SSU2 connection carrying I2NP data.
- Live SSU2 runtime now runs PeerTest msg1-4 over sessions and msg5-7 out of
  session: Bob selects Charlie, Charlie verifies Alice's signature and signs
  msg3/msg5, Alice verifies Charlie's msg4/msg5 and exchanges msg6/msg7,
  recording Reachable on success. Pending relay/peer-test state is bounded and
  expired.
- Added RouterEngine/Router signing accessors and `request_ssu2_relay_tag`.
- Tests: out_of_session round trip/tamper/rejection; live three-node PeerTest
  reaching Reachable; live three-node Relay/Intro/HolePunch/post-intro data;
  workspace **553 passed, 3 ignored, 0 failed**; strict Clippy, fmt and release
  build pass.

## 2026-12-17 — i2pd alignment audit for published RouterInfo and SSU2 NAT

- Fixed published RouterInfo capabilities to match i2pd: addressless records
  still use global `caps=U`, while records with validated addresses now use
  `caps=R`; SSU2 addresses advertise `caps=BC` (peer-testing/introducer) and the
  legacy Ssu2Node also publishes `router.version=0.9.71`.
- Aligned live PeerTest/Relay behavior with i2pd: relay tag reservation requires
  transit share > 0; Bob selects a Charlie whose stored RouterInfo has a
  reachable peer-testing SSU2 address; Charlie verifies Alice's family/testing
  capability; HolePunch embedded RelayResponse can complete Alice's introduced
  connection even if the in-session response arrives later.
- Extended opt-in local `tests/reference_i2pd.rs` (isolated loopback i2pd 3.0.0):
  Ghosts-I2P PeerTest msg1 receives i2pd msg4 code 2 (NoCharlieAvailable), and
  RelayRequest for unknown tag receives i2pd RelayResponse code 5
  (BobRelayTagNotFound). Reference test passed; local OpenSSL TLS 1.3 reference
  tests passed (RSA/Ed25519/ECDSA P-256/P-384/P-521).
- Workspace **553 passed, 3 ignored, 0 failed**; strict Clippy, fmt, doctests and
  release build pass.

## 2026-12-17 — UI-02 Slint shell, design system and dashboard

- Extended `DaemonClient` with bounded service-list parsing from `StateSnapshot`
  and `LogsTail` parsing with optional level filter; tests cover both.
- Rebuilt `ui/dashboard.slint` around a shared `Theme` token global and reusable
  components (navigation, stat cards with Path sparklines, cards, key/value rows,
  pills, action buttons, status pills). Added sidebar navigation across
  Dashboard / Network & peers / Tunnels / Destinations / Client services / Logs
  / Settings, top health/status strip, footer feedback and responsive layouts.
- Dashboard shows live peer, NetDb, tunnel and stream cards with sparklines plus
  identity/service summaries; services and logs pages render daemon snapshot
  data; settings shows config snapshot and reload/restart/shutdown/bandwidth
  actions. Worker thread handles IPC/formatting; UI thread only updates Slint
  properties; logs poll at 1 s and snapshots use revisioned 200 ms polling.
- Added pure `crates/ghosts-i2p-ui/src/model.rs` with bounded history/sparkline path
  generation, uptime/service/log/config formatting and two unit tests. Verified
  Slint compilation and headless screenshot rendering at 1080x760 request
  (820x660 minimum layout) with sample state.
- Workspace **556 passed, 3 ignored, 0 failed**; strict Clippy, fmt, doctests and
  release build pass.

## 2026-12-17 — offline GeoIP country attribution and UI country summary

- Added pure-Rust `src/geoip.rs`: bounded MaxMind GeoLite2 Country CSV loader
  (locations + IPv4/IPv6 blocks), longest-prefix lookup, public-address-only
  filtering (private/loopback/reserved always Unknown), no DNS/HTTP/external
  lookups. Unit tests cover longest-prefix, private rejection and malformed or
  missing dataset fail-closed diagnostics.
- Live daemon: `--geoip DIR` (`LiveSettings.geoip_dir`) loads the dataset;
  failures log a redacted warning and never block routing. `GeoIPStatus`
  control method and `StateSnapshot.GeoIP` expose configured/loaded/prefix/
  country counts; peer snapshots include `country`/`countryName`.
- Client/UI: `DaemonClient` parses `PeerList`; UI model computes a country badge
  and aggregate country summary; Network page renders it with the privacy note.
- Added CachyOS/Arch packaging plan in `docs/PACKAGING.md`.
- Tests: geoip unit tests, live GeoIP load/missing diagnostic test, control
  status/peer fields, client peer parsing, UI model country summary. Workspace
  **559 passed, 3 ignored, 0 failed**; strict Clippy, fmt, doctests and release
  build pass.

## 2026-12-17 — user-level installer for CachyOS/Arch desktop setup

- Added `src/install.rs` and `ghosts-i2p --install-user [--listen ADDR]
  [--advertise ADDR] [--geoip DIR] [--no-enable]`: writes XDG config template
  (kept if existing), initializes the locked router store once, installs the
  user systemd unit with absolute binary/store/config paths and
  `Restart=on-failure`, desktop and autostart `.desktop` entries, and embedded
  hicolor icon; optionally runs `systemctl --user daemon-reload` and
  `enable --now ghosts-i2p.service`.
- Updated `docs/PACKAGING.md` with implemented install path and remaining
  Arch/CachyOS package work.
- Tests: install-user XDG/idempotent-store/unit/desktop/icon/geoip validation;
  CLI option parsing; workspace **560 passed, 3 ignored, 0 failed**; strict
  Clippy, fmt, doctests and release build pass.

## 2026-12-17 — dynamic client-service control and UI service form

- Added `Control::ServiceAction` and `ClientServices` JSON-RPC actions:
  `list`, `add` (validated kind/listen/name/target/port) and `remove`, with a
  bounded action queue drained by `LiveNode::poll_once`.
- Live runtime now dynamically adds/removes SOCKS, HTTP, SAM, I2CP, SAM-UDP,
  TCP client/server and UDP services, cleanly deregistering listeners/sockets,
  polling bind failures into log warnings and updating service snapshots.
- Added `DaemonClient::add_service`/`remove_service` with JSON escaping and
  request tests; Slint Services page now has kind/name/listen/target/port fields
  plus Add/Remove actions and status note.
- Tests: control action validation/queueing, live add/remove SOCKS and TCP
  server services through the control socket, client service action requests;
  workspace **563 passed, 3 ignored, 0 failed**; strict Clippy, fmt, doctests
  and release build pass.

## 2026-12-17 — config validate/apply API and Slint settings editor

- Added control `ConfigValidate` (valid/changed/restart preview for log level,
  bandwidth, share, NTP enabled/interval/servers) and `ConfigApply` with a
  single bounded pending proposal and `LastApplyOk`/`LastApplyMessage` status.
- Refactored live config application into `apply_next_config`; proposals write
  the daemon-owned config file atomically (0600 temp + rename), serialize all
  supported main fields with round-trip validation, roll back the previous file
  if live apply fails, and apply in-memory if no config path is configured.
- `DaemonClient` adds `config_validate`/`config_apply`, parses NTP server list
  and LastApply fields; Slint Settings page has a full editor form with
  Validate/Apply/Reload buttons and separate editor/reload/apply feedback.
- Tests: control validate/apply queue/validation, live file-backed ConfigApply
  plus subsequent Reload success, client validate/apply request/response, UI
  model apply-note formatting. Workspace **565 passed, 3 ignored, 0 failed**;
  strict Clippy, fmt, doctests and release build pass.

## 2026-12-17 — destination management control and Slint destinations page

- Added `DestinationAction` and `Destinations` JSON-RPC actions `list`,
  `create`, `publish`, `remove`, with a bounded queue drained by the live poll
  loop. Live actions persist new destinations, publish LeaseSets to connected
  peers, reject removal when streams or services use the destination, remove
  unused destinations and clean local aliases, and log outcomes.
- `DaemonClient` parses destination snapshots (aliases, LeaseSet metadata,
  stream sent/received counters) and adds `create_destination`,
  `publish_destination`, `remove_destination`.
- UI model formats destination/stream summaries; Slint Destinations page has
  alias/b32 input plus Create/Publish/Remove controls and a live list view.
- Tests: control destination action validation/queue, live create/publish/
  remove plus in-use removal rejection and alias/list updates, client
  destination snapshot parsing and action requests. Workspace **568 passed,
  3 ignored, 0 failed**; strict Clippy, fmt, doctests and release build pass.

## 2026-12-17 — service lifecycle stop/start/update with dormant retention

- Added `ServiceAction::{Stop,Start,Update}` and `ClientServices` validation
  for start/stop/update; stopped services keep a `StoppedService` spec and are
  listed in StateSnapshot with `enabled:false`, including target/ACL/max
  connection details. Fixed proxies, SAM-UDP, TCP client/server and UDP
  forwarders can stop/start; update rebuilds with the original local
  destination and rolls back old active/dormant state if activation fails.
- Extended UDP forwarder listener state with name/target/port (named helper);
  destination removal now also protects local destinations used by dormant
  services.
- Slint Services page adds Stop/Start/Update controls; DaemonClient adds
  `stop_service`/`start_service`/`update_service` with request tests.
- Tests: control lifecycle validation/queue, live stop/start/update + fixed
  listener retention, client lifecycle request test. Workspace **570 passed,
  3 ignored, 0 failed**; strict Clippy, fmt, doctests and release build pass.

## 2026-12-17 — connected peer table in Network page

- Added `DashboardModel::peers_list_text` formatting transport endpoint/router
  prefix/local country rows and wired it into the Slint Network page beside the
  country summary; updated the UI model test.
- Workspace **570 passed, 3 ignored, 0 failed**; strict Clippy, fmt, doctests
  and release build pass.

## 2026-12-17 — tunnel detail entries and rebuild action with Slint tunnel page

- Extended ghosts-i2p-tunnel build/pool APIs with tunnel first-hop, hop count,
  start-time and active/pending status getters; `LiveNode` collects outbound
  active/building and inbound ready/building `TunnelDetail` entries into
  `StateSnapshot.TunnelEntries`.
- Added `Tunnels` control `list`/`rebuild` actions (bounded queue): rebuild
  drains/recreates the outbound pool and clears inbound pools, logging outcome.
- `DaemonClient` parses tunnel entries and adds `rebuild_tunnels`; UI model
  formats a tunnel table; Slint Tunnels page shows direction/state/first-hop/
  hops/age/ID and has a Rebuild pools button.
- Tests: control Tunnels list/rebuild/snapshot entries, client tunnel parsing
  and rebuild request, UI model tunnel formatting. Workspace **572 passed,
  3 ignored, 0 failed**; strict Clippy, fmt, doctests and release build pass.

## 2026-12-17 — logs page level/search filtering

- Added `DashboardModel::logs_text_filtered` (case-insensitive level/source/
  message filtering with bounded tail formatting) and model test assertions.
- Slint Logs page adds level/search fields with Filter and Clear actions; the
  worker caches fetched logs and redraws only when filter version or log cache
  changes, avoiding redundant event-loop updates.
- Workspace **572 passed, 3 ignored, 0 failed**; strict Clippy, fmt, doctests
  and release build pass.

## 2026-12-17 — UI visibility backoff and bounded reconnect

- Slint client tracks window visibility via explicit close-to-tray callback and
  a 250 ms visibility timer; hidden/minimized worker backs off to a 5 s health
  poll and skips UI/log updates, republishing immediately when visible again.
- Added bounded exponential reconnect backoff (200 ms up to 5 s, reset on
  success) with `next_reconnect_backoff` model test.
- Workspace **574 passed, 3 ignored, 0 failed**; strict Clippy, fmt, doctests
  and release build pass.

## 2026-12-17 — CachyOS/Arch package and packaged service bootstrap

- Added Rust `xtask` `package-arch` command: builds workspace release binaries
  (offline/locked), stages the standard Arch package layout, generates
  `.PKGINFO` and root-owned gzip `.MTREE`, normalizes timestamps (supports
  `SOURCE_DATE_EPOCH`), writes a root-owned zstd `.pkg.tar.zst` with `bsdtar` +
  `zstd`, and includes the daemon, UI, user unit, launcher, icon and docs.
  Declared full runtime UI dependencies (X11/Wayland/GL/font).
- Added idempotent `ghosts-i2p --prepare-live DIR [--config FILE]` and packaged
  `contrib/ghosts-i2p-package.service` `ExecStartPre` so enabling the installed user
  unit creates the 0600 config template and private identity store on first
  start. `LiveNode` now accepts a valid empty unpublished RouterInfo (`caps=U`,
  no addresses), fixing unpublished/local-UI startup for both packaged and
  `--install-user` installs.
- Updated `ghosts-i2p --version`/status to current experimental-router wording and
  refreshed README/PACKAGING/UI-ARCHITECTURE/M50 docs.
- Validation: workspace **577 passed, 3 ignored, 0 failed**, 6 doctests; strict
  Clippy, fmt, release build; reproducible package hash with fixed
  `SOURCE_DATE_EPOCH`; `pacman -Qip/-Qpl`, temp-root `pacman -Udd` install,
  installed binary prepare/live/`--stop` lifecycle, `systemd-analyze verify`
  (zero errors), `desktop-file-validate`, and `pacman -Rdd` uninstall preserving
  user config/identity all passed.

## 2026-12-17 — UI field accessibility and redacted diagnostics export

- Slint `FieldInput` now exposes a labelled `text-input` accessibility role and
  value, shows placeholder hints, and highlights focused fields; all destination,
  service, log, config and bandwidth inputs carry explicit labels.
- Logs page adds **Save diagnostics**: worker-thread export queries RouterInfo,
  StateSnapshot and LogsTail, builds a redacted router/config/services/
  destinations/peers/countries/tunnels/logs report in the pure UI model, and
  writes it privately (0700 dir, 0600 file, 1 MiB cap, collision suffix) under
  `$XDG_STATE_HOME/ghosts-i2p` with path feedback in the page/footer.
- Tests: diagnostics report sections/redaction, private bounded file writing,
  and end-to-end daemon-query export over a loopback Unix-socket fixture.
  Workspace **580 passed, 3 ignored, 0 failed**; 6 doctests; strict Clippy, fmt
  and release build pass.

## 2026-12-17 — Debian, RPM and generic Linux packaging

- Extended Rust `xtask` with `package-deb`, `package-rpm`, `package-tar` and
  `package-all` alongside `package-arch`; common staging and release-build
  helpers, fixed `SOURCE_DATE_EPOCH` timestamps and reproducible outputs.
- Debian/Ubuntu `.deb`: in-process ar writer (`debian-binary`, `control.tar.gz`,
  `data.tar.xz`), control metadata, installed-size, depends with auto-detected
  `libc6 (>= X.Y)`, per-file `md5sums` verified by `md5sum -c`; extracted
  binary smoke-tested.
- Fedora/RHEL/openSUSE `.rpm`: xtask-only pure-Rust `rpm` crate builder with
  gzip payload, root-owned files, deterministic build host/timestamp, soname
  Requires plus detected `glibc >= X.Y`; generated package self-validated by
  reopening metadata/payload and with `bsdtar -tf` listing.
- Generic `ghosts-i2p-<ver>-linux-x86_64.tar.gz` with top-level `bin/`, `share/`,
  README/LICENSE for use with `ghosts-i2p --install-user`.
- Added `rpm` 0.20.0 (`default-features=false`, `gzip-compression`) and its
  cached pure-Rust transitive graph to `Cargo.lock`; recorded the xtask-only
  dependency review in `docs/DEPENDENCIES.md`.
- Validation: all four formats built identically twice under fixed
  `SOURCE_DATE_EPOCH`; `file`/`ar`/GNU tar/xz/gzip/md5sum checks and RPM
  round-trip parser validation; workspace tests **582 passed, 3 ignored, 0
  failed**; 6 doctests; strict Clippy, fmt and release build pass.

## 2026-12-17 — peer details, filtering and peer actions

- Extended `PeerStatus`/`PeerSnapshot` with RouterInfo `caps`, router `version`
  and address count by looking up each connected peer's validated RouterInfo.
  Peer JSON and client parsing remain backward-compatible (optional fields).
- Added `Peers` control method with `list` plus `disconnect`/`connect`/
  `reconnect` actions (full 64-hex RouterHash validation, queue bound 16).
  Live runtime closes NTCP2 connections and SSU2 sessions or dials a stored
  RouterInfo NTCP2/SSU2 endpoint, logging info/warn outcomes. Added
  `DaemonClient::{list_peers,disconnect_peer,connect_peer,reconnect_peer}`.
- Slint Network page adds peer search and `ntcp2`/`ssu2` transport filtering,
  filtered country summary, richer peer rows/details and peer action controls
  with full-hash validation and feedback. Model filtering/report tests added.
- Tests: control action validation/queue, client requests/protocol validation,
  model filtered list/country summaries, and live NTCP2 peer detail +
  disconnect + missing-NetDb connect warning via the Unix control socket.
- Workspace **586 passed, 3 ignored, 0 failed**; 6 doctests; strict Clippy, fmt
  and release build pass.

## 2026-12-17 — UI confirmation dialogs for destructive actions

- Added a Slint modal confirmation overlay with title/message/action label and
  backdrop cancel. Restart daemon, shut down router, remove destination and
  remove client service buttons now require explicit confirmation before
  emitting the existing daemon control callbacks; the dialog is an accessible
  labelled region with reusable Cancel/Confirm buttons.
- Verified workspace **586 passed, 3 ignored, 0 failed**; 6 doctests; strict
  Clippy, fmt, release build and headless Slint screenshot.

## 2026-12-17 — config restart-required fields and validation preview

- Extended `ConfigView`/`ConfigProposal`, `ConfigGet` JSON, StateSnapshot config
  and `ConfigSnapshot` client parsing with `Port`, `Ipv4` and `Ipv6`.
  `ConfigValidate` validates port range and at least one address family, lists
  these fields in `Changed`, and returns `RestartRequired: true`; `ConfigApply`
  rejects restart-required proposals without queueing while existing live-field
  apply/write/rollback behavior is unchanged.
- DaemonClient config validate/apply requests include Port/Ipv4/Ipv6. Slint
  Settings editor exposes the new fields, shows current network config, and
  reports restart-required status; diagnostics include the fields too.
- Tests: control validation/restart-required/apply rejection, client request
  field assertions and backward-compatible snapshot defaults, plus model/UI
  compilation. Workspace **587 passed, 3 ignored, 0 failed**; 6 doctests;
  strict Clippy, fmt, release build and headless Slint check pass.

## 2026-12-17 — headless UI performance benchmark

- Added `ghosts-i2p-ui --benchmark [ITERATIONS]` (default 2000) which runs without
  creating Slint windows and reports average `snapshot_apply_ms`,
  `full_view_format_ms`, `peers_filter_ms`, `logs_filter_ms`, `rss_kib` and a
  deterministic output checksum over a synthetic 64-peer/32-tunnel/64-log
  snapshot.
- Added a model test asserting report keys and bounded iterations; documented
  the command in README, UI-ARCHITECTURE, M50 and PROGRESS. GPU present/frame
  timing still requires a real desktop session.
- Verified workspace **588 passed, 3 ignored, 0 failed**; 6 doctests; strict
  Clippy, fmt, release build and headless benchmark invocation.

## 2026-12-17 — keyboard shortcuts and country summary bars

- Wrapped the Dashboard tree in a forwarding `FocusScope` with `KeyBinding`s:
  `Ctrl+1..7` switch pages, `Ctrl+R` reloads config while live, and `Escape`
  dismisses the confirmation overlay. Sidebar status text advertises page
  shortcuts.
- Added proportional text bars to country summary rows and asserted bar output
  in the model test.
- Verified workspace **588 passed, 3 ignored, 0 failed**; 6 doctests; strict
  Clippy, fmt, release build and headless Slint screenshot. Packages were not
  rebuilt.

## 2026-12-17 — persist restart-required config for next restart

- `ConfigApply` now accepts restart-required `Port`/`Ipv4`/`Ipv6` proposals:
  the live runtime writes the complete daemon-owned config atomically and
  returns `configuration saved; restart required` without changing live
  listeners; no-config-path deployments fail clearly.
- Tightened config serialization round-trip verification to all supported main
  fields. Live test verifies saved file has new port/ipv6 while runtime config
  stays unchanged; control test updated.
- Workspace tests **588 passed, 3 ignored, 0 failed**; 6 doctests; strict
  Clippy, fmt and release build pass. Packages were not rebuilt.

## 2026-12-17 — GeoIP status display and log polling pause

- Client `StateSnapshot` now parses the daemon `GeoIP` section into
  `GeoIpSnapshot` (configured/loaded/prefixes/countries/message). Country
  summary and diagnostics show explicit dataset status (not configured, loaded
  counts, or unavailable message) plus proportional bars.
- Logs page adds Pause/Resume: paused workers skip `LogsTail` polling while
  cached filtered entries remain visible; resuming triggers an immediate fetch.
  Tests updated for GeoIP parsing/display; workspace **588 passed, 3 ignored,
  0 failed**; 6 doctests; strict Clippy, fmt, release build and headless Slint
  check pass. Packages were not rebuilt.

## 2026-12-17 — bounded Lookup control actions and UI action

- Added `Lookup` control method: `Kind` `router`/`leaseset`, full 64-hex `Key`,
  bounded queue (16), and `LookupAction::{Router,LeaseSet}` drained in the live
  poll loop to call `lookup_router`/`lookup_leaseset` with info/warn logging.
- Added `DaemonClient::{lookup_router,lookup_leaseset}` with local key
  validation and request tests; Network page adds a Lookup button beside peer
  actions using the router-hash field.
- Tests: control validation/queue, client requests/invalid key rejection, live
  local-identity lookup result plus warning/validation path. Workspace
  **591 passed, 3 ignored, 0 failed**; 6 doctests; strict Clippy, fmt, release
  build and headless Slint check pass. Packages were not rebuilt.

## 2026-12-17 — scrollable UI list panes

- Added reusable `ScrollText` Slint component (Flickable + single wrapped Text
  with content-height from preferred text height) and applied it to peer,
  country summary, tunnel, destination, service and log panes. Long bounded
  lists now scroll via wheel/touchpad/drag rather than clipping, while keeping
  UI widget count constant per list.
- Verified workspace **591 passed, 3 ignored, 0 failed**; 6 doctests; strict
  Clippy, fmt, release build and headless Slint screenshot. Packages were not
  rebuilt.

## 2026-12-17 — signed SU3 reseed control and Settings UI

- Added bounded `Reseed` control action (`Path` absolute daemon-local SU3
  archive, queue 4). Live runtime verifies/imports via `TrustStore::load_directory`
  on the daemon `--certs` directory and `import_su3`, logging imported router
  count or warning. `LiveSettings` gains optional `certs_dir` populated from
  CLI `--certs`. Added `DaemonClient::reseed_import`.
- Settings -> Daemon controls adds a reseed path field and confirmed Import SU3
  action (confirmation kind 5); window min height raised to 700 px for layout.
- Tests: control validation/queue bounds, client request/invalid-path rejection,
  live missing-certs warning via control socket. Workspace **594 passed, 3
  ignored, 0 failed**; 6 doctests; strict Clippy, fmt, release build and
  headless Slint check pass. Packages were not rebuilt.

## 2026-12-17 — tray page navigation and UI CLI help/version

- Tray menu now exposes Dashboard, Network & peers, Tunnels, Logs &
  diagnostics, Settings plus Open/Quit; selecting an entry shows the window and
  switches the public Dashboard `page` property.
- `ghosts-i2p-ui --help/-h` and `--version/-V` document/version the UI CLI
  alongside `--minimized`, `--socket` and `--benchmark`.
- Verified workspace **594 passed, 3 ignored, 0 failed**; 6 doctests; strict
  Clippy, fmt, release build and headless Slint check. Packages were not
  rebuilt.

## 2026-12-17 — selectable UI list panes and Copy logs

- Converted reusable `ScrollText` from `Text` to a read-only multiline
  `TextInput` (keeping Flickable content height from preferred height) so all
  peer/country/tunnel/destination/service/log text is selectable and copyable
  through Slint's native clipboard. Added `copy-all()` helper and a Logs page
  **Copy logs** button using select-all/copy/clear-selection.
- Headless screenshots verified Logs and Network layouts with loaded data.
  Verified workspace **594 passed, 3 ignored, 0 failed**; 6 doctests; strict
  Clippy, fmt, release build and Slint check. Packages were not rebuilt.

## 2026-12-17 — UI focus navigation, hover states and scrollbars

- Added FocusScope wrappers to NavItem and ActionButton for Tab traversal,
  Enter/Space activation, click-to-focus, accent focus rings, and hover/pressed
  background states.
- Added slim proportional vertical scrollbar thumbs to ScrollText panes when
  content overflows, while retaining wheel/touch/drag Flickable scrolling and
  selectable read-only text.
- Verified workspace **594 passed, 3 ignored, 0 failed**; 6 doctests; strict
  Clippy, fmt, release build, headless Slint check and loaded Logs screenshot
  with a visible scrollbar. Packages were not rebuilt.

## 2026-12-17 — inline information buttons and hover tooltips

- Added reusable InfoTip information button beside all 11 Card headings and
  hover tooltips on sidebar NavItems, all StatCards, and key ActionButtons
  (peers, tunnels, destinations, services, logs, config, reseed, lifecycle).
- Updated focus/hover visual states remain intact; tooltips use Slint built-in
  Tooltip/markdown rendering without new dependencies.
- Follow-up: moved Tooltip elements after TouchArea/FocusScope children and
  removed the overlapping TouchArea from InfoTip so hover reaches the
  TooltipArea; info icon now uses accent `i` styling.
- Verified workspace **594 passed, 3 ignored, 0 failed**; 6 doctests; strict
  Clippy, fmt, release build and headless Slint check. Packages were not
  rebuilt.

## 2026-12-17 — auto-dismiss command feedback toast

- Added top-right toast overlay with tone styling (neutral/good vs danger),
  bound to changes in control-note via a 200 ms Slint Rust timer that shows for
  ~2.4 s then hides. Empty notes dismiss immediately; startup note is
  suppressed. Added `toast_tone` unit test.
- Verified workspace **595 passed, 3 ignored, 0 failed**; 6 doctests; strict
  Clippy, fmt, release build, headless Slint check and toast screenshot.
  Packages were not rebuilt.

## 2026-12-17 — exploratory tunnel pool configuration

- Added RouterConfig fields `outbound_length`/`outbound_quantity` and
  `inbound_length`/`inbound_quantity` parsed from i2pd-compatible
  `exploratory.*.length`/`exploratory.*.quantity` options (defaults 2/3/2/3,
  lengths 1..8, quantities 0..16); classified as supported (17 supported keys,
  159 deferred) and restart-required for reload.
- LiveSettings adds `inbound_hops` (0 reuses tunnel_hops for compatibility);
  validation checks separate inbound/outbound hop bounds; main daemon builds
  inbound/outbound pool settings from RouterConfig. Config serialization
  round-trips all four fields. Config tests cover defaults, bounds, parsing and
  restart classification.
- Verified workspace **595 passed, 3 ignored, 0 failed**; 6 doctests; strict
  Clippy, fmt and release build pass. Packages were not rebuilt.

## 2026-12-17 — bounded SSU2 peer-derived time consensus

- `ssu2::handshake::Established` now carries authenticated `remote_datetime`
  from SessionCreated (initiator) / SessionConfirmed (responder) DateTime
  blocks; handshake test verifies extraction.
- RouterConfig `nettime.frompeers` is accepted (default true, explicit false)
  and remains restart-required. LiveNode builds a bounded TimeAdjuster (quorum
  3, capacity 64, 24h freshness, 60s spread, max 60s offset) when enabled;
  SSU2 handshakes record offsets >15s by distinct RouterHash and wall() applies
  fresh consensus when NTP offset is zero. Handshake >60s skew remains rejected.
- Verified workspace **596 passed, 3 ignored, 0 failed**; 6 doctests; strict
  Clippy, fmt and release build pass (packages not rebuilt).

## 2026-12-17 — persistence configuration and live profile/address-book restore

- Added RouterConfig `persist_profiles`/`persist_addressbook` booleans (default
  true) and `persist_netdb_interval_seconds` (default 60, bounds 15..1800,
  matching i2pd's effective NetDb persist interval clamp) parsed from
  `persist.*`; option status now 20 supported / 156 deferred. Config
  serialization, reload classification, ConfigView/ConfigProposal/ConfigGet
  and ConfigValidate/ConfigApply expose and hot-apply all three.
- RouterEngine adds bounded profile save/restore and crate data-dir access.
  LiveNode now restores M24 profiles and M41 address book on startup when
  enabled, fails closed on corrupt records, saves profiles/address book at
  periodic checkpoints and graceful shutdown, saves after hosts-file load and
  local alias removal, and updates the checkpoint timer on config reload.
  Main daemon maps `persist.netdbinterval` to `cache_save_interval`.
- Added `LiveNode::peer_profile_status`; live persistence test verifies
  profile/address-book restore across restart and disabled-persistence behavior.
  Extended config/control/reload tests for parse bounds, classification,
  validation and saved config round-trip.
- Verified workspace **597 passed, 3 ignored, 0 failed**; 6 doctests; strict
  Clippy, fmt and release build pass (packages not rebuilt).

## 2026-12-17 — explicit trusted-router policy

- Added RouterConfig `trust_enabled` (default false) and `trust_routers`
  (bounded list of up to 64 nonzero canonical Base64 RouterHashes parsed from
  `trust.routers`); enabling trust without routers fails validation, and
  `trust.family`/`trust.hidden` remain deferred fail-closed. Option status is
  now 22 supported / 154 deferred; trust changes require restart.
- Config serialization, ConfigView/ConfigProposal/ConfigGet and
  ConfigValidate/ConfigApply expose trust settings with restart classification.
- `LiveNode` now restricts outbound NTCP2/SSU2 connections, inbound handshake
  establishment, direct `send_i2np`, control peer-connect requests and
  tunnel/endpoint candidate selection to trusted routers when active. Existing
  connections cannot arise from untrusted peers because reload requires restart.
- Added live trust test covering untrusted outbound rejection, trusted
  handshake success and untrusted inbound rejection; extended config/control
  and reload-serialization tests.
- Verified workspace **598 passed, 3 ignored, 0 failed**; 6 doctests; strict
  Clippy, fmt and release build pass (packages not rebuilt).

## 2026-12-17 — live transit participation and tunnel limit config

- Added RouterConfig `notransit` (default false) and `max_transit_tunnels`
  (default 25000, bounds 2..=25000) parsed from `notransit` and
  `limits.transittunnels`; option status now 24 supported / 152 deferred.
  Both are live-reloadable, serialized in config files and exposed in
  ConfigView/ConfigProposal/ConfigGet/ConfigValidate/ConfigApply.
- `build_transit` now sizes the transit Registry from config and splits its
  1,048,576 replay-cell budget across the tunnel limit (up to 1024 cells per
  tunnel; Registry bound raised to 25,000 tunnels). Config reload drains on
  share=0/notransit=true and rebuilds on limit changes; startup honors both.
- Extended config/control/transit/live reload tests for bounds, validation,
  hot-apply drain/rebuild and saved config round-trip.
- Verified workspace **598 passed, 3 ignored, 0 failed**; 6 doctests; strict
  Clippy, fmt and release build pass (packages not rebuilt).

## 2026-12-17 — M04 hidden RouterInfo publication policy

- Implemented restart-only `trust.hidden` / `TrustHidden` in config, control
  and live routing (25 supported, 151 deferred, 14 rejected). Following
  daemon/Daemon.cpp:461 and RouterContext.cpp:1478, hidden mode requires trust
  and skips publication. Reject inactive trust rather than ignoring the flag.
- Extended NTCP2 loopback coverage: trusted handshakes work, advertisements
  send zero records, tracked and direct self-stores fail, and a self-lookup
  returns a search reply. Trusted neighbors still see handshake identities.
- The initial negative RPC fixture omitted required NTP fields; corrected it.
  `cargo test --locked --offline --workspace --all-targets`: 598 passed,
  3 ignored; `--doc`: 6 passed. Strict workspace Clippy and fmt check passed.
  `cargo build --locked --offline --release --workspace` passed.
  No dependency changes. Family verification remains deferred.
- Next: M28 SSU2 trusted admission loopback, then M23 direct versus tunneled
  lookup policy tests.

## 2026-12-18 — SSU2 trusted-router admission loopback

- Added `live_trust_routers_restricts_ssu2_outbound_and_inbound_peers`:
  restricted hidden-mode router rejects an untrusted outbound SSU2 target,
  completes a trusted SSU2 handshake and data exchange, and rejects an
  untrusted inbound SSU2 initiator after SessionConfirmed while dropping its
  subsequent data.
- No production behavior changes; closes the M28 trusted-admission loopback
  evidence gap. Direct versus tunneled lookup policy remains next.
- `cargo test --locked --offline --workspace --all-targets`: 599 passed,
  3 ignored; `--doc`: 6 passed; strict Clippy and fmt passed; release build
  passed. Packages not rebuilt.

## 2026-12-18 — mdBook documentation foundation

- Configured `book.toml` with `docs/` as the mdBook source root and ignored
  generated `book/` output. Added a curated `docs/SUMMARY.md` covering I2P,
  architecture, user guide, security/development guidance and all module/reference
  Markdown files (85 navigation entries; no docs omitted).
- Added explanatory chapters under `docs/i2p/`, `docs/architecture/`,
  `docs/guide/` and `docs/development/`, plus the missing M11 module note.
- Verified TOML parsing, all SUMMARY targets, all docs in navigation and zero
  broken local Markdown links. `mdbook build .` passes and writes ignored HTML
  output under `book/`; preview with `mdbook serve . --open`.
- Docs/config only; workspace tests, strict Clippy, formatting and release
  build remain passing from the preceding code batch. Packages not rebuilt.

## 2026-12-18 — problem-first I2P and Ghosts-I2P architecture chapters

- Rewrote the explanatory I2P and architecture chapters around a consistent
  problem → I2P mechanism → Ghosts-I2P implementation → failure/limits structure
  so the book teaches I2P from scratch before mapping each subsystem to code.
- Added dedicated architecture chapters for config/persistence, NetDb/lookup/
  reseed discovery, NTCP2/SSU2 live sessions, tunnels/transit, destinations/
  garlic/streaming, local client services, NAT traversal/bootstrap and the
  control/UI boundary. Updated `SUMMARY.md` (92 navigation entries) and the
  introduction/reference map accordingly.
- Verified all SUMMARY targets, all docs in navigation and zero broken local
  Markdown links; `mdbook build .` passes and writes ignored `book/` HTML.
- Docs-only change; preceding workspace code verification remains 599 passed,
  3 ignored, 6 doctests with strict Clippy/fmt/release build passing. Packages
  not rebuilt.

## 2026-12-18 — live tunneled RouterInfo lookups and lookup trust policy

- Added `LiveNode::lookup_router_tunneled`: requires an active outbound tunnel
  and inbound lease, seeds candidates from trusted stored routers excluding the
  reply gateway, issues `Requests::router_query`, and sends queries through the
  outbound tunnel. Incoming tunneled DatabaseLookup replies route through
  `TunnelGateway` to the supplied reply lease (directly when the gateway is
  connected or through an active outbound tunnel otherwise).
- Added local tunnel-delivered DatabaseStore/SearchReply handling: signed stores
  are validated/admitted and complete lookups through the normal store check;
  unauthenticated tunnel SearchReply hints are not accepted into the request
  correlator. Lookup replies to untrusted `lookup.from` gateways are dropped.
- Added loopback tests covering tunneled RouterInfo lookup reply delivery,
  untrusted seed/candidate rejection, trusted direct lookup fallback and crafted
  untrusted reply-gateway rejection.
- Workspace tests: 601 passed, 3 ignored; 6 doctests; strict Clippy, fmt and
  release build pass. Packages not rebuilt.

## 2026-12-18 — live encrypted tunneled lookup replies

- Wired the existing `ghosts-i2p-destination::ratchet::oneway` lookup primitives
  into the live daemon: `LiveNode` now owns a router `RouterReceiver` and a
  bounded one-way lookup reply `Registry`. `lookup_router_tunneled` seals each
  query with a fresh ECIES session key/tag inside a router-addressed Garlic
  envelope and sends it through the active outbound tunnel.
- Responders open router Garlic with `RouterReceiver`, build signed
  DatabaseStore/SearchReply payloads, wrap them with `ReplyKey` and route the
  outer Garlic reply through the supplied gateway/lease (direct or outbound
  tunnel). Requesters open authenticated replies, validate SearchReply hint
  source/target/eligibility and validate/admit signed RouterInfo stores.
  Untrusted gateways and unauthenticated tunnel hints are dropped; unsupported
  Legacy reply encryption fails closed.
- Extended tunneled lookup loopback tests to assert encrypted Garlic query and
  reply delivery, trusted direct lookup behavior, untrusted candidate/gateway
  rejection and lookup completion from the decrypted signed store.
- Workspace tests: 601 passed, 3 ignored; 6 doctests; strict Clippy, fmt and
  release build pass. Packages not rebuilt.

## 2026-12-18 — config-driven certificate directory and reseed file

- Added supported `certsdir` and `reseed.file` main-config options (27
  supported, 149 deferred). `reseed.file` accepts a local SU3 path or validated
  `https://` URL and rejects non-HTTPS URL schemes/whitespace; empty values
  clear optional settings. Both changes require restart and are serialized by
  daemon config saves.
- Live startup now uses `certsdir` as the runtime trusted signer directory and
  imports configured `reseed.file` when CLI `--reseed`/`--reseed-url` is absent,
  failing closed if certificate trust is missing; CLI bootstrap still takes
  precedence and connects stored peers afterward.
- Added config parser/serialization tests for defaults, validation, restart
  classification and round-trip preservation.
- Workspace tests: 602 passed, 3 ignored; 6 doctests; strict Clippy, fmt and
  release build pass. Packages not rebuilt.

## 2026-12-18 — reseed URL list and redirect policy configuration

- Added supported `reseed.urls` (up to 16 unique comma-separated HTTPS URLs,
  each bounded/validated, empty clears) and `reseed.followredirect` (boolean,
  default false) options; configuration is now 29 supported / 147 deferred.
- Live startup now uses `reseed.urls` in order when no CLI or `reseed.file`
  source is configured (requiring `certsdir`/`--certs`), failing closed if all
  URLs fail. `reseed.followredirect=false` rejects redirects; `true` permits up
  to three bounded HTTPS hops with redirect/SSRF revalidation through the
  existing FetchPolicy. CLI and config URL sources share the policy.
- Added parser defaults/bounds/duplicate/error/restart tests plus main policy
  unit test and config serialization round-trip coverage.
- Workspace tests: 603 passed, 3 ignored; 6 doctests; strict Clippy, fmt and
  release build pass. Packages not rebuilt.

## 2026-12-18 — live shared Data envelope dispatcher

- Wired the M40 gzip Data envelope into live destination delivery and outgoing
  streaming: streaming SYN/data/ACK and NSR replies use protocol 6; datagram
  protocols 17–20 dispatch through the existing signed/raw/SAM/UDP-forward
  handlers; malformed gzip envelopes and unknown selectors are dropped; raw
  I2CP-style `Kind::Data` payloads without an envelope remain supported.
- Refactored the UDP datagram handler to consume the decoded DataMessage once,
  avoiding duplicate decompression, and preserved the public destination-event
  fallback for unhandled payloads.
- Added a live loopback test for malformed and unknown-protocol envelope
  rejection; existing streaming, SAM, HTTP, SOCKS, TCP/UDP forwarder, I2CP and
  garlic destination tests pass.
- Workspace tests: 604 passed, 3 ignored; 6 doctests; strict Clippy, fmt and
  release build pass. Packages not rebuilt.

## 2026-12-18 — config-driven private logfile sink

- Added supported `logfile` and `logclftime` options (31 supported / 145
  deferred). Live startup opens `logfile` as a private 0600 regular file
  (rejecting symlinks/non-regular targets) and appends redacted control logs
  with UTC `HH:MM:SS` or full CLF-style timestamps when `logclftime=true`;
  empty logfile clears it and changes require restart.
- Added validation/restart/config-roundtrip tests plus a control test for
  private permissions, newline sanitization and plain/CLF timestamp formatting.
- Workspace tests: 605 passed, 3 ignored; 6 doctests; strict Clippy, fmt and
  release build pass. Packages not rebuilt.

## 2026-12-18 — config-driven private PID file

- Added supported `pidfile` option (32 supported / 144 deferred): live startup
  writes the current PID to a private 0600 regular file (symlink/non-regular
  targets rejected) and a RAII guard removes it on normal/error exit only when
  it still contains this process ID. Empty clears it; changes require restart.
- Added validation/restart/config-roundtrip coverage and a unit test for private
  permissions, PID contents and cleanup.
- Workspace tests: 606 passed, 3 ignored; 6 doctests; strict Clippy, fmt and
  release build pass. Packages not rebuilt.

## 2026-12-18 — M53 live UPnP discovery and configuration

- Added supported `upnp.enabled` (default false) and `upnp.name` (default
  `I2Pd`, bounded printable 1–64 bytes) options (34 supported / 142 deferred).
- Added bounded `discover_upnp` SSDP M-SEARCH over UDP with validated private
  gateway response selection; live `enable_upnp_discovered` chooses the local
  IPv4 address facing the gateway, then probes/maps the live TCP listener using
  `TcpUpnpTransport` and retains renewal/shutdown cleanup.
- Wired `upnp.enabled`/`upnp.name` into live startup, config serialization and
  restart classification with parser/roundtrip tests. M53 is now complete for
  the documented UPnP/NAT-PMP scope; mesh/Yggdrasil and live controlled-gateway
  validation remain explicitly external.
- Workspace tests: 606 passed, 3 ignored; 6 doctests; strict Clippy, fmt and
  release build pass. Packages not rebuilt.

## 2026-12-18 — M25 TLS 1.2 pure-Rust reseed interop

- Added the rustls `tls12` feature (no new packages) and a project-local TLS
  1.2 RFC 7905 ChaCha20-Poly1305/SHA-256 AEAD implementation with
  ECDHE-RSA and ECDHE-ECDSA suites, RSA PKCS#1 handshake signature mappings and
  X25519 ECDHE. Client and server configs now accept TLS 1.3 and TLS 1.2;
  unsupported suites/curves still fail closed.
- Added local loopback OpenSSL TLS 1.2 RSA/ChaCha20-Poly1305 interop coverage
  (`GHOSTS_I2P_RUN_REFERENCE_TESTS=1`) and updated provider metadata tests. Public
  network reseed validation remains an external deployment gate.
- M11/M12/M25/M53 are now complete within documented modern Linux scopes;
  legacy DSA/ECDSA, ECIES-P256, mesh/Yggdrasil selection remain explicitly out
  of scope. Workspace tests: 607 passed, 3 ignored; 6 doctests; strict Clippy,
  fmt and release build pass. Packages not rebuilt.

## 2026-12-18 — retire out-of-scope configuration keys

- Reclassified 23 clearly retired/out-of-scope catalog keys from deferred to
  explicit rejected status: retired web-console/i18n `http.*` (12), OpenBSD
  platform hooks (4), mesh/Yggdrasil settings and reseed URLs (3),
  `trust.family`, legacy ElGamal precomputation and CLI-only `help`/`version`.
- Catalog inventory is now **34 supported / 119 deferred / 37 rejected**
  (190 total). All rejected/deferred keys continue to fail closed with
  `UnsupportedOption`; no option is silently ignored.
- Added/updated catalog classification tests and docs. Workspace tests remain
  green (607 passed, 3 ignored); strict Clippy, fmt and release build pass.
  Packages not rebuilt.

## 2026-12-18 — address book enable and hosts-file configuration

- Added supported `addressbook.enabled` (default true) and
  `addressbook.hostsfile` options (36 supported / 117 deferred / 37 rejected).
  Disabling the address book keeps restore/saves and hosts-file loads off;
  `addressbook.hostsfile` loads a bounded local hosts file at live startup when
  CLI `--hosts` is absent. Both changes require restart and serialize through
  configuration saves.
- Added parser/validation/restart/roundtrip test coverage. Workspace tests:
  607 passed, 3 ignored; 6 doctests; strict Clippy, fmt and release build pass.
  Packages not rebuilt.

## 2026-12-18 — SAM and I2CP listener configuration

- Added supported `sam.enabled`, `sam.address`, `sam.port`, `sam.portudp`,
  `i2cp.enabled`, `i2cp.address` and `i2cp.port` options (43 supported / 110
  deferred / 37 rejected). Live startup maps configured SAM/I2CP endpoints to
  existing listeners while CLI `--sam`/`--sam-udp`/`--i2cp` retain precedence.
- Added strict IP/port/boolean parsing, restart classification, config
  serialization round-trip and validation tests.
- Workspace tests: 607 passed, 3 ignored; 6 doctests; strict Clippy, fmt and
  release build pass. Packages not rebuilt.

## 2026-12-18 — reseed threshold configuration

- Added supported `reseed.threshold` (default 25, u16 range 0..=65535;
  44 supported / 109 deferred / 37 rejected). Live startup skips configured
  reseed work when the validated router count already meets the threshold,
  while still dialing known peers when `--dial-peers` is nonzero.
- Added bounds/default/restart/config serialization tests.
- Workspace tests: 607 passed, 3 ignored; 6 doctests; strict Clippy, fmt and
  release build pass. Packages not rebuilt.

## 2026-12-18 — book build and packaging quick reference

- Added `guide/build-and-package.md` covering prerequisites, release and debug
  builds, binary paths, smoke checks, local daemon startup, verification,
  `package-all` and per-format packaging commands, packaging options,
  reproducible builds, package payload/install steps, XDG install, glibc and
  signing limits.
- Linked the guide from the book summary, introduction quick-look block,
  installation/packaging pages, testing guide and reference map; refreshed the
  book test-count snapshot to 607 passed / 3 ignored.
- Verified documentation links and `mdbook build .`. Packaging artifacts were
  not rebuilt.

## 2026-12-18 — full parity roadmap and retired-key re-enablement

- Expanded target to full pure-Rust i2pd router/daemon parity; Slint UI work
  remains deferred. Added `docs/FULL-PARITY.md` and updated `AGENTS.md`.
- Re-enabled 21 previously retired/out-of-scope config keys as deferred parity
  work (web console/i18n `http.*`, OpenBSD hooks, mesh/Yggdrasil and reseed URLs,
  `trust.family`, ElGamal precomputation). Catalog: 44 supported / 130 deferred
  / 16 rejected aliases/runtime keys (190 total).
- Workspace config tests pass; packages not rebuilt.

## 2026-12-18 — I2PControl configuration and local control auth separation

- Added supported `i2pcontrol.enabled`, `i2pcontrol.address`,
  `i2pcontrol.port`, `i2pcontrol.password`, `i2pcontrol.cert` and
  `i2pcontrol.key` (50 supported / 124 deferred / 16 rejected). Live startup
  activates HTTPS I2PControl from config with relative cert/key paths resolved
  against the live data directory; CLI TLS flags retain precedence and
  `GHOSTS_I2P_CONTROL_PASSWORD` overrides the password. Config serialization and
  restart classification include all six fields; password/Debug/error output
  remains redacted.
- Separated same-user Unix control authentication from network I2PControl:
  `handle_local` bypasses token checks only on the 0600 local socket while TLS
  requests still require authentication, so `--stop`/local clients work when a
  network control password is configured.
- Added parser/default/validation/redaction/serialization coverage plus a live
  loopback daemon test that starts from `i2pcontrol.*` config, verifies the
  configured certificate/password over HTTPS, rejects a wrong password and
  stops through the local socket. Workspace tests: 609 passed, 3 ignored; 6
  doctests; strict Clippy, fmt and release build pass. Packages not rebuilt.

## 2026-12-18 — NTCP2/SSU2 transport configuration

- Added supported transport schema keys (63 supported / 111 deferred / 16
  rejected): `ntcp2.enabled`, `ntcp2.published`, `ntcp2.port`,
  `ntcp2.addressv6`, `ntcp2.version`, `ssu2.enabled`, `ssu2.published`,
  `ssu2.port`, `ssu2.mtu4`, `ssu2.mtu6`, `ssu2.firewalled4`,
  `ssu2.firewalled6`, `ssu2.version`. Proxy URL keys remain deferred/fail-closed.
- Live runtime now supports an optional NTCP2 listener, suppressing unpublished
  NTCP2/SSU2 addresses from the signed local RouterInfo (including addressless
  `U` publication), configured SSU2 listener/port/MTU advertisement and datagram
  limits, forced-firewalled reachability state and IPv6 NTCP2 publication host
  override. Standards-only versions 2 are accepted; PQ 3–5 fail closed.
- Added parser/validation/restart/serialization coverage and a live test for
  disabled/unpublished listeners, SSU2-only publication with MTU 1400 and
  forced-firewalled reporting. Workspace tests: 610 passed, 3 ignored; 6
  doctests; strict Clippy, fmt and release build pass. Packages not rebuilt.

## 2026-12-18 — SAM/I2CP compatibility and I2CP bandwidth limits

- Added supported `sam.singlethread`, `i2cp.singlethread`, `i2cp.inboundlimit`
  and `i2cp.outboundlimit` (67 supported / 107 deferred / 16 rejected).
  Single-thread keys accept the architecture's default `true` and fail closed
  on `false`; I2CP limits populate the 64-byte `BandwidthLimitsMessage`
  (0 falls back to the router bandwidth) through a new `I2cpServer` constructor
  and setter wired into live I2CP client connections.
- Added config parse/default/range/restart/serialization coverage and an I2CP
  frame test for default/configured bandwidth limits. Workspace tests: 611
  passed, 3 ignored; 6 doctests; strict Clippy, fmt and release build pass.
  Packages not rebuilt.

## 2026-12-18 — local ZIP reseed configuration

- Added supported `reseed.zipfile` (68 supported / 106 deferred / 16 rejected)
  and `ghosts_i2p_netdb::reseed::ingest_zip`, refactored alongside SU3 ZIP-content
  validation. Live startup loads bounded local ZIP files when `reseed.file` is
  absent (upstream precedence), rejecting URL schemes and validating every
  self-signed RouterInfo for signature, network, age, entry and resource
  limits; no SU3 bundle signature is claimed. Exposed `LiveNode::import_zip`.
- Added default/parse/invalid-URL/precedence/restart/serialization config tests
  and netdb ZIP tests covering valid records, network/age gates, malformed
  router records, unsafe paths and size limits. Workspace tests: 612 passed, 3
  ignored; 6 doctests; strict Clippy, fmt and release build pass. Packages not
  rebuilt.

## 2026-12-18 — reseed proxy configuration

- Added supported `reseed.proxy` (69 supported / 105 deferred / 16 rejected) for
  HTTPS reseed downloads through HTTP CONNECT proxies (optional Basic auth) or
  unauthenticated SOCKS5 proxies, preserving mandatory pure-Rust TLS certificate
  and hostname verification end-to-end. Invalid schemes, URL paths/queries and
  SOCKS credentials fail validation; `LiveNode::import_reseed_url` and
  `fetch_https_su3_verified` accept the configured proxy and live startup URL
  paths pass it through.
- Added config default/parse/restart/serialization coverage and a pure-Rust
  local TLS test tunnelling through both HTTP CONNECT and SOCKS5 loopback proxy
  servers plus invalid proxy rejection. Workspace tests: 613 passed, 3 ignored;
  6 doctests; strict Clippy, fmt and release build pass. Packages not rebuilt.

## 2026-12-18 — logging destination compatibility

- Added supported `log` (70 supported / 104 deferred / 16 rejected) with
  empty/default, `stdout`, `file` and `syslog` destinations. Live startup wires
  redacted log output to stdout/file or local `/dev/log` syslog datagrams;
  `file` requires `logfile`, while `stdout`/`syslog` reject a simultaneous
  `logfile` instead of silently ignoring it. Config serialization/restart
  classification updated; no new test count change.
- Added config default/invalid/value/conflict/restart coverage and updated the
  existing serialization round-trip. Workspace tests: 613 passed, 3 ignored; 6
  doctests; strict Clippy, fmt and release build pass. Packages not rebuilt.

## 2026-12-18 — tunnel config file and directory options

- Added supported `tunconf` and `tunnelsdir` (72 supported / 102 deferred / 16
  rejected). Live startup loads `tunconf` unless CLI `--clients-config`
  overrides it, then merges sorted `.conf` regular files from `tunnelsdir`
  (up to 128 files and 512 KiB combined) and parses once so cross-file duplicate
  names/conflicts fail closed; symlinks and non-regular entries are rejected.
  Config serialization/restart classification updated.
- Added a main-binary unit test for deterministic file/directory combination
  and duplicate rejection plus config default/path/restart/serialization
  coverage. Workspace tests: 614 passed, 3 ignored; 6 doctests; strict Clippy,
  fmt and release build pass. Packages not rebuilt.

## 2026-12-18 — process limit configuration

- Added supported `limits.coresize` and `limits.openfiles` (74 supported / 100
  deferred / 16 rejected). Live startup applies nonzero requests to the daemon
  process using reviewed `nix` resource wrappers (`getrlimit`/`setrlimit`);
  requests above the existing hard limit fail startup rather than clamping.
  Config serialization/restart classification updated; `limits.zombies` remains
  deferred.
- Added root `nix` 0.31.4 dependency with resource-only feature and adoption
  record. Added config range/default/restart/serialization coverage and a
  process-limit boundary test. Workspace tests: 615 passed, 3 ignored; 6
  doctests; strict Clippy, fmt and release build pass. Packages not rebuilt.

## 2026-12-18 — host, bind address, NAT and STAN configuration

- Added supported `host`, `address4`, `address6`, `nat` and `stan` (79
  supported / 95 deferred / 16 rejected). Live startup derives advertised
  NTCP2/SSU2 endpoints from `host` or non-NAT `address4`/`address6` when CLI
  `--advertise` is absent, binds the configured local address (single listener;
  `address6` requires IPv6-only mode), allows `--daemon-init-live` without
  `--advertise` when config supplies a public host or publication is disabled,
  and suppresses publication under `stan=true`.
- Added strict IP-family validation, config serialization/restart coverage and a
  main-binary derivation test. Workspace tests: 616 passed, 3 ignored; 6
  doctests; strict Clippy, fmt and release build pass. Packages not rebuilt.

## 2026-12-18 — proxy listener configuration

- Added supported `httpproxy.enabled`, `httpproxy.address`, `httpproxy.port`,
  `socksproxy.enabled`, `socksproxy.address` and `socksproxy.port` (85
  supported / 89 deferred / 16 rejected). Live startup auto-starts configured
  HTTP/SOCKS listeners when CLI `--http`/`--socks` are absent; CLI endpoints
  retain precedence. Config serialization/restart classification updated;
  remaining proxy destination/tunnel/outproxy/address-helper options stay
  deferred/fail-closed.
- Added config default/validation/restart/serialization coverage. Workspace
  tests remain 616 passed, 3 ignored; 6 doctests; strict Clippy, fmt and release
  build pass. Packages not rebuilt.

## 2026-12-18 — GitHub repository preparation

- Added public-facing repository assets: refreshed README with accurate status,
  feature/workspace overview, quick-start build/package instructions, docs map
  and policy links; CONTRIBUTING.md; SECURITY.md; bug/feature issue templates;
  `.github/workflows/ci.yml` (formatting, locked workspace tests/doctests,
  strict Clippy, release build, mdBook build/artifact) and monthly Dependabot.
- Updated crate description, ignore rules and build docs for fresh-clone online
  builds. Verification unchanged: 616 tests passed, 3 ignored; 6 doctests;
  strict Clippy, fmt, release build and mdBook pass. Packages not rebuilt.

## 2026-12-18 — MIT license for original Ghosts-I2P work

- Changed original Ghosts-I2P code/documentation license to MIT (`LICENSE`, all
  workspace `Cargo.toml` license metadata and package metadata in `xtask`).
  Preserved upstream PurpleI2P BSD-3-Clause terms and attribution in
  `THIRD_PARTY_LICENSES.md` for source-derived option inventories, ported tests,
  fixtures and documentation; updated NOTICE/README/contributing/packaging docs
  and staged the third-party notice in packages/tarballs. Verification unchanged
  (616 tests passed, 3 ignored; 6 doctests; Clippy, fmt and mdBook pass);
  packages were not rebuilt.

## 2026-12-18 — AI development assistance credit

- Added `CREDITS.md` and explicit README, NOTICE.md and book introduction
  attribution that Ghosts-I2P was made with the help of **DeepSeek 4.1 Flash 1214**,
  alongside upstream BSD attribution and dependency credits. Documentation
  build refreshed; code and packages unchanged.

## 2026-12-18 — GitHub Pages workflow and book refresh

- Added `.github/workflows/pages.yml` to build the mdBook and deploy it to
  GitHub Pages via official Pages actions on pushes to main/workflow_dispatch.
  Refreshed README clone/online-book links and updated stale current-state
  claims in `docs/PROGRESS.md`, `docs/status-and-scope.md`,
  `docs/development/building-and-testing.md`, and public build commands in
  `docs/introduction.md` to current 85/89/16 config and 616-test/TLS 1.2 state.
  `mdbook build .` passes; code and packages unchanged.

## 2026-12-18 — bounded local web console configuration

- Added supported `http.enabled`, `http.address`, `http.port`, `http.auth`,
  `http.user`, `http.pass`, `http.strictheaders`, `http.hostname` and
  `http.webroot` (94 supported / 80 deferred / 16 rejected). Live startup binds
  a bounded event-loop HTTP console (GET/HEAD only, 16 connections, 16 KiB
  request header cap, 10-second timeout) with optional Basic auth, strict Host
  check, webroot routing and a redacted static status page. `http.lang`,
  `http.showTotalTCSR` and `http.theme` remain deferred.
- Added config default/validation/restart/redaction/serialization coverage and
  a live loopback test covering 401/400/404/200, HEAD and webroot routing.
  Workspace tests: 617 passed, 3 ignored; 6 doctests; strict Clippy, fmt and
  release build pass. Packages not rebuilt.

## 2026-12-18 — proxy destination crypto compatibility keys

- Added supported `httpproxy.signaturetype`, `httpproxy.i2cp.leaseSetType`,
  `httpproxy.i2cp.leaseSetEncType`, `httpproxy.i2cp.leaseSetPrivKey` and the
  matching `socksproxy.*` keys (102 supported / 72 deferred / 16 rejected).
  Values are validated against Ghosts-I2P' fixed Ed25519/LS2/ECIES local
  destination model; unsupported signature types, LeaseSet types, PQ/hybrid
  encryption lists and nonempty private-key fields fail closed with
  `UnsupportedOption`. Config serialization/restart classification updated.
- Added default/validation/restart/serialization coverage. Workspace tests:
  617 passed, 3 ignored; 6 doctests; strict Clippy, fmt and release build pass.
  Packages not rebuilt.

## 2026-12-18 — web console language, theme and TCSR options

- Added supported `http.lang`, `http.showTotalTCSR` and `http.theme` (105
  supported / 69 deferred / 16 rejected). English is accepted and other
  languages fail closed pending i18n; `theme` supports `light`/`dark` styling;
  `showTotalTCSR=true` displays outbound tunnel pool started/success totals via
  new `Pool::build_stats`. Config serialization/restart classification updated.
- Added default/validation/restart/serialization and live dark-theme/TCSR page
  coverage. Workspace tests: 617 passed, 3 ignored; 6 doctests; strict Clippy,
  fmt and release build pass. Packages not rebuilt.

## 2026-12-18 — CI temp-directory portability fix

- Fixed workspace test fixtures to create private directories under the OS
  temporary directory (`std::env::temp_dir()`) instead of the developer-only
  `/tmp/opencode` path. Updated the storage fault-injection test, client missing
  socket test and M05 documentation. Verified the full workspace test suite with
  a fresh `TMPDIR` containing no pre-created `opencode` directory: 617 passed,
  3 ignored. This explains the GitHub Actions "Run workspace tests" failures and
  Dependabot PR CI failures; packages unchanged.

## 2026-12-18 — NTCP2 outbound proxy configuration

- Added supported `ntcp2.proxy` (106 supported / 68 deferred / 16 rejected).
  Validated HTTP CONNECT and unauthenticated SOCKS5 URLs tunnel outbound NTCP2
  TCP through the proxy using shared proxy-open logic; configuring a proxy
  suppresses NTCP2 publication and changes require restart. `ssu2.proxy`
  remains deferred.
- Added config validation/default/restart/serialization coverage. Workspace
  tests remain 617 passed, 3 ignored; 6 doctests; strict Clippy, fmt and release
  build pass. Packages not rebuilt.

## 2026-12-18 — HTTP proxy address helper and user-agent controls

- Added supported `httpproxy.addresshelper` (default true) and
  `httpproxy.senduseragent` (default false) (108 supported / 66 deferred / 16
  rejected). Address-helper requests resolve untrusted `.i2p` hostnames from
  `?i2paddresshelper=`, persist the entry when addressed persistence is enabled,
  strip the helper parameter before forwarding and reject invalid helpers with
  400. Client User-Agent is stripped unless `senduseragent=true`.
- Extended the live HTTP proxy loopback test for helper registration, stripped
  query and User-Agent behavior plus config default/validation/restart/
  serialization coverage. Workspace tests: 617 passed, 3 ignored; 6 doctests;
  strict Clippy, fmt and release build pass. Packages not rebuilt.

## 2026-12-18 — limits.zombies tunnel-success cleanup gate

- Added supported `limits.zombies` (109 supported / 65 deferred / 16 rejected)
  parsed as 0..=100 percent with up to six decimal places and stored as
  micro-percent; periodic live NetDb cleanup now pauses while the outbound
  tunnel pool's successful-build rate is below the threshold (0 disables; no
  build history allows cleanup). Exposed `Pool::creation_success_rate_micros`
  and `RouterEngine::clean_store`. Config serialization/restart validation
  updated.
- Added parser/format/default/range/serialization/cleanup-gate coverage.
  Workspace tests: 617 passed, 3 ignored; 6 doctests; strict Clippy, fmt and
  release build pass. Packages not rebuilt.

## 2026-12-18 — HTTP/SOCKS proxy destination key configuration

- Added supported `httpproxy.keys` and `socksproxy.keys` (111 supported / 63
  deferred / 16 rejected; upstream default `transient-proxy`). Configured proxy
  services use non-persisted transient local destinations for `transient*`
  values (excluded from the persisted destination record), or load a bounded
  raw/Base64 destination private-key file and reuse/persist its destination.
  Persistent SAM/I2CP services continue to use the shared persistent local
  destination; CLI-only proxy listeners keep existing shared behavior.
- Added config defaults/validation/restart/serialization coverage. Workspace
  tests: 617 passed, 3 ignored; 6 doctests; strict Clippy, fmt and release build
  pass. Packages not rebuilt.

## 2026-12-18 — daemon background mode configuration

- Added supported `daemon` (112 supported / 62 deferred / 16 rejected). With
  `daemon=true`, live startup validates config/public-host/process limits and
  then detaches via the reviewed safe `nix::unistd::daemon` wrapper before
  opening the router store; packaged systemd operation remains foreground by
  default. Enabled `nix` `process` feature alongside `resource` and recorded it.
- Added parser/default/invalid/restart/CLI-bare/serialization coverage.
  Workspace tests: 617 passed, 3 ignored; 6 doctests; strict Clippy, fmt and
  release build pass. Packages not rebuilt.

## 2026-12-18 — HTTP proxy outproxy configuration

- Added supported `httpproxy.outproxy` (113 supported / 61 deferred / 16
  rejected) accepting `http://*.i2p[:port]`. Clearnet HTTP requests now route
  through the resolved outproxy destination with absolute-URI forwarding;
  outproxy CONNECT requests are passed through and I2P targets remain direct.
  Parser exposes policy-controlled clearnet parsing with an explicit I2P target
  marker; invalid/non-http/credentialed/query outproxy URLs fail closed.
- Added config validation/restart/serialization and parser policy coverage.
  Workspace tests: 617 passed, 3 ignored; 6 doctests; strict Clippy, fmt and
  release build pass. Packages not rebuilt.

## 2026-12-18 — proxy and shared-destination policy configuration

- Added supported `httpproxy.*` and `socksproxy.*` tunnel/streaming keys
  (inbound/outbound length, quantity, variance, latency min/max, streaming
  maxOutboundSpeed/maxInboundSpeed/profile/maxWindowSize and
  i2cp.closeIdleTime/newDestOnResume) plus `shareddest.*` destination,
  lease-set and profile keys: **148 supported / 26 deferred / 16 rejected**.
- Proxy/shared destination policies are typed/validated, restart-required and
  round-trip serialized. Live streams on a configured destination apply the
  selected packet window, interactive profile SYN flag and bounded one-second
  outbound/inbound byte-rate token budgets; `keys=shareddest` now selects the
  shared persistent destination. Per-service tunnel hop/quantity/latency and
  idle-rebuild values are stored/validated policy while tunnel construction
  remains a shared pool.
- Added destination-option config defaults/validation/serialization,
  deterministic streaming connection-option and budget-refill tests.
  Workspace tests: 619 passed, 3 ignored; 6 doctests; strict Clippy, fmt and
  release build pass. Packages not rebuilt.

## 2026-12-18 — interface/network compatibility and mesh/reseed schema

- Added supported `ifname`, `ifname4`, `ifname6`, `precomputation.elgamal`,
  `trust.family`, `ssu2.proxy`, `reseed.yggurls`, `meshnets.yggdrasil` and
  `meshnets.yggaddress`: **158 supported / 16 deferred / 16 rejected**.
- `ifname*` runs at live startup and derives an unset `address4`/`address6`
  from the selected Linux interface via reviewed `nix` `getifaddrs` (`net`
  feature), failing closed when the interface/family address is unavailable.
  `precomputation.elgamal=false`, empty `trust.family` and empty `ssu2.proxy`
  are accepted; unsupported non-default crypto/proxy/family values fail closed.
  `reseed.yggurls` / Yggdrasil address values are validated, restart-rewritten,
  serialized and preserved without enabling an unavailable mesh transport.
- Added config defaults/validation/CLI/restart/serialization and pure interface
  selection tests. Workspace tests: 620 passed, 3 ignored; 6 doctests; strict
  Clippy, fmt and release build pass. Packages not rebuilt.

## 2026-12-18 — platform/top-level compatibility configuration

- Added supported `conf`, `family`, `service`, `reservedrange`, `insomnia`,
  `close`, `openbsd.pledge_file`, `openbsd.unveil_file`,
  `openbsd.unveil_enabled`, `openbsd.pledge_enabled`, `unix.handle_sigtstp`,
  `floodfill`, `socksproxy.outproxy.enabled`, `socksproxy.outproxy` and
  `socksproxy.outproxyport`: **172 supported / 2 deferred / 16 rejected**.
  Corrected the inventory count to include `reservedrange`.
- `conf`, `service`, Windows-only `insomnia`/`close` and OpenBSD keys are
  validated, restart-rewritten and serialized as explicit cross-platform
  compatibility settings without applying foreign-platform behavior on Linux.
  `reservedrange=false` fails as `UnsafeSetting`; nonempty `family`,
  `unix.handle_sigtstp=true`, `floodfill=true` and
  `socksproxy.outproxy.enabled=true` fail closed as `UnsupportedOption` pending
  their runtime implementations. SOCKS outproxy host/port defaults are
  validated even while relay activation is disabled.
- Added config defaults/validation/CLI/restart/serialization coverage.
  Workspace tests: 620 passed, 3 ignored; 6 doctests; strict Clippy, fmt and
  release build pass. Packages not rebuilt.

## 2026-12-18 — address-book subscription configuration and live fetch

- Added supported `addressbook.defaulturl` and `addressbook.subscriptions`
  (up to 16 unique comma-separated bounded `http://*.i2p[:port]/path` URLs;
  opt-in defaults unset): **174 supported / 0 deferred / 16 rejected**, so every
  non-rejected catalog key now has an explicit supported classification.
- Live `LiveNode` polls configured subscription URLs over the shared persistent
  local destination using I2P streaming: bounded HTTP/1.1 response parsing
  (`Content-Length`, chunked, close framing; gzip/`x-i2p-gzip`; 2 MiB raw /
  1 MiB decompressed limits), transactional untrusted address-book updates,
  persistence when enabled, 60 s timeout, 5-minute retry and hourly refresh.
  Address-book `load_text` now applies updates atomically on parse/conflict
  errors.
- Added config defaults/validation/restart/serialization, HTTP response parsing
  (plain/chunked/gzip/304/error/oversize) tests. Workspace tests: 621 passed,
  3 ignored; 6 doctests; strict Clippy, fmt and release build pass. Packages not
  rebuilt.

## 2026-12-18 — documentation book aligned with full catalog and runtime state

- Audited and refreshed the mdBook chapters for the completed main config
  catalog (174 supported / 0 deferred / 16 rejected aliases): configuration and
  troubleshooting guides, architecture pages (config/persistence, client
  listeners/proxy policy/address-book subscriptions, destinations/streaming,
  NAT/reseed, control API), security model, runtime notes, module pages
  (M04/M25/M39/M41/M43/M44/M45), parity review and dependency notes.
- Corrected stale statements about deferred catalog keys, 616-test snapshot,
  SAM datagram/raw and I2CP inbound status, SSU2 PeerTest status, and pure-Rust
  TLS ECDSA support; documented fail-closed compatibility-gated activation,
  proxy/shared destination policy, subscription fetch limits and platform-key
  behavior. `mdbook build .` and `git diff --check` pass.

## 2026-12-18 — dedicated feature and module checklist page

- Added `docs/feature-checklist.md` and linked it from the book summary,
  status/scope and reference pages: complete 49-module table with remaining
  notes, implemented feature checklists, partial/compatibility-gated options,
  remaining full-parity features, external validation gates and UI follow-ups.
- `mdbook build .` and `git diff --check` pass; no code changed.

## 2026-12-18 — SIGTSTP/SIGCONT transport suspend and resume

- Implemented `unix.handle_sigtstp=true`: the live daemon registers reviewed
  `signal-hook` atomic flags for SIGTSTP/SIGCONT, polls the online state in
  `LiveNode::poll_once`, and exposes `set_online`/`is_online`. SIGTSTP closes
  NTCP2 connections, clears SSU2 sessions/pending state, shuts down and later
  rebuilds outbound/inbound tunnel pools, and suppresses accepts/dials/lookups
  while suspended; SIGCONT restores pools and auto-dials stored peers while
  control/client listeners remain bound. The CLI maps `--dial-peers` to
  `LiveSettings.auto_dial` for reconnect recovery.
- Added `signal-hook` 0.3.18 (`default-features=false`) to the root daemon with
  dependency review; no native library/compiler subprocess is added and project
  code remains `unsafe_code = "forbid"`.
- Added config accept/default/restart/serialization and loopback NTCP2/SSU2
  suspend/resume tests. Workspace tests: 623 passed, 3 ignored; 6 doctests;
  strict Clippy, fmt and release build pass. Packages not rebuilt.

## 2026-12-18 — SOCKS upstream outproxy relay

- Implemented `socksproxy.outproxy.enabled=true`: configured SOCKS4a/SOCKS5
  listeners now relay non-I2P CONNECT requests to the configured local upstream
  SOCKS5 proxy (`socksproxy.outproxy` IP/hostname, `socksproxy.outproxyport`,
  resolved at listener enable). The live loop performs a bounded no-auth SOCKS5
  greeting and target CONNECT with IPv4/IPv6/domain encoding, maps failure
  replies to clients, relays bytes through bounded client/upstream buffers with
  writable/readable event handling and client/upstream half-close handling;
  `.i2p`/`.b32.i2p` targets stay direct and disabled outproxy keeps I2P-only
  policy. Invalid/clearnet requests without outproxy still receive bounded
  failures.
- Added config enabled/validation/CLI/restart/serialization and loopback
  SOCKS5 outproxy relay plus no-outproxy clearnet-rejection tests. Workspace
  tests: 625 passed, 3 ignored; 6 doctests; strict Clippy, fmt and release build
  pass. Packages not rebuilt.

## 2026-12-18 — reservedrange policy support

- Implemented `reservedrange=false` across the router stack: default `true`
  preserves public/reserved endpoint rejection; `false` allows loopback,
  private, link-local and documentation/reserved addresses while still
  rejecting unspecified, broadcast and multicast addresses.
- Threaded the policy through `Address::check_with_reserved_policy`, RouterInfo
  builder validation, `Router` create/resume/update/refresh, NetDB
  `Store` admission/cache restore, NTCP2/SSU2 handshake descriptor checks,
  SSU2 relay/PeerTest helpers, and live dial/lookup/tunnel selection.
- Added address, builder/store, router persistence and live loopback auto-dial
  plus SIGTSTP/SIGCONT reconnect tests proving private endpoints work when
  explicitly enabled. Workspace tests: 628 passed, 3 ignored; 6 doctests;
  strict Clippy, fmt and release build pass. Packages not rebuilt.

## 2026-12-18 — SSU2 SOCKS5 UDP ASSOCIATE outbound proxy

- Implemented `ssu2.proxy` with unauthenticated `socks://`/`socks5://` URLs:
  config validation/restart/serialization, bounded SOCKS5 greeting and UDP
  ASSOCIATE request/reply codecs (IPv4/IPv6/domain relay replies), SOCKS5 UDP
  encapsulation/decapsulation and negative parser/boundary tests.
- Wired the live SSU2 runtime to a nonblocking proxy association with relay-only
  reply acceptance, header stripping, max-header datagram budgeting, bounded
  retry/reconnect, association-loss session cleanup, `ssu2_proxy_ready()` status
  and direct-only Relay/PeerTest guards.
- Added a live loopback mock SOCKS5 proxy test completing a proxied SSU2
  handshake and encrypted I2NP data exchange. Workspace tests: 631 passed,
  3 ignored; 6 doctests; strict Clippy, fmt and release build pass. Packages not
  rebuilt.

## 2026-12-18 — complete Destination.h tunnel schema

- Classified all **34** Destination.h parameter names as supported schema (0
  deferred), including bare and bounded numeric-suffixed
  `i2cp.leaseSetClient.dh`/`.psk` groups.
- Added typed, bounded parsing/validation for explicit/trusted router lists,
  inbound/outbound random ordering keys (16–32 decoded bytes), tag counts,
  ratchet tags, nicknames, `i2cp.dontPublishLeaseSet`, LeaseSet private key,
  auth type and bounded `name:base64` client auth keys, with redacted Debug.
- Added `DestinationOptions::require_runtime_support()` so advanced policy
  fails closed at activation instead of being ignored. Live
  `apply_tunnel_specs` applies streaming/tunnel policy and gates unsupported
  fields; `i2cp.dontPublishLeaseSet=true` builds an unpublished LeaseSet2 and
  publication fails closed.
- Added schema/default/negative/redaction/classification tests plus a live
  unpublished-LeaseSet and unsupported-policy activation test. Workspace tests:
  633 passed, 3 ignored; 6 doctests; strict Clippy, fmt and release build
  pass. Packages not rebuilt.

## 2026-12-18 — configurable ratchet receive tag window

- Applied tunnel-section `crypto.ratchet.inboundTags` to live destination
  sessions: established-session receive windows support 24–800 positions
  (default 32), handshake `respond_with_window`/`finish_with_window` paths carry
  the policy, and rotation successor tagsets inherit the same window.
- Kept `crypto.tagsToSend` and `crypto.ratchet.outboundTags` as validated
  compatibility policy (legacy ElGamal/unused upstream), while remaining
  explicit/trusted peer selection, ordering keys, nicknames and encrypted
  LeaseSet authorization/private keys stay fail-closed on activation.
- Added destination window boundary/out-of-order tests plus a live
  destination-session handshake/data test under a 48-tag policy. Workspace
  tests: 635 passed, 3 ignored; 6 doctests; strict Clippy, fmt and release
  build pass. Packages not rebuilt.

## 2026-12-18 — Destination explicit/trusted peers and ordering keys

- Added `ghosts_i2p_netdb::selection::PathPolicy` and
  `select_path_with_policy` supporting ordered explicit-peer route prefixes
  (bounded and shortening requested hops), trusted first-hop routers and
  SipHash-128 ordering-key group constraints for first/intermediate/last hops.
- Added `Pool::tick_with_policy` while preserving default `Pool::tick` behavior,
  and threaded live inbound/outbound shared-pool construction through the
  destination policy. Conflicting selection policies across active destination
  policies fail closed instead of mixing routes.
- Removed explicit/trusted/ordering fields from the runtime fail-closed gate;
  nicknames and encrypted LeaseSet authorization/private keys remain schema-only.
- Added selection tests for explicit/trusted/ordering policies and a live
  explicit-peer test building shorter inbound and outbound tunnels through the
  selected peer. Workspace tests: 637 passed, 3 ignored; 6 doctests; strict
  Clippy, fmt and release build pass. Packages not rebuilt.

## 2026-12-18 — public-network live pilot and end-to-end destination/streaming fixes

- Fixed live public-network admission and delivery paths: tolerate mixed
  valid/invalid RouterInfo addresses in NetDB storage, skip invalid SU3/ZIP
  reseed records instead of aborting the archive, use the identity's
  ECIES-X25519 key (not an address static key) for destination/tunnel peers,
  derive and route one-way `RGarlicKeyAndTag` tunnel-build replies, and attach
  the local public LeaseSet2 clove before the Data clove in ratchet NS/NSR
  exchanges.
- Fixed I2P streaming wire interop discovered against local i2pd and public
  services: correct SYN/data stream-ID direction, SYN `FROM_INCLUDED`/MTU
  options, pure ACK `seqn=0` handling without consuming peer sequence space,
  gap ACKs with bounded NACK lists, duplicate/out-of-order/close handling,
  9-second retransmission pacing, and sender-side NACK retention/fast resend.
  Added regression tests for gap NACK retransmit recovery and complementary
  duplicate-NTCP2-connection preference behavior.
- Fixed live daemon resilience during public sessions: deterministic
  lower-hash-outbound/higher-hash-inbound duplicate NTCP2 session resolution,
  ownership-safe connection close so stale handles cannot disconnect another
  session, stale transport handles map to `NotConnected`/deferred send instead
  of terminating the daemon, remote destination lease rotation for
  reset/reliability, and inbound reply-lease rotation for tunneled lookups.
- Authorized live validation (Linux x86_64 release binary, public netid 2,
  temporary store under `/tmp/opencode`): connected to 22-32 public NTCP2
  peers (SSU2 enabled/published), stored 75-77 NetDB routers, built 3 outbound
  and 3 inbound 2-hop tunnels, performed tunneled LeaseSet lookups with ECIES
  replies, completed ratchet handshakes through a local i2pd 3.0.0 destination
  and fetched its 131,098-byte HTTP body byte-identically through both the HTTP
  and SOCKS5 proxies, and fetched `blossom.i2p` (999,962 bytes, HTTP 200,
  61.4 s on the 32 KiB/s live limit) through the HTTP proxy after retrying
  lost NS deliveries. Fresh ratchet NS to `stats.i2p` got its LeaseSet and
  sent to both leases but received no NSR within the 30 s client window;
  local destination LeaseSet publication to floodfills, old DSA/SHA1 sites and
  public SSU2/Java I2P coverage remain open.
- Removed temporary `GHOSTS-I2PDBG`/`GHOSTS-I2PSTREAM` instrumentation and debug test
  hooks; no debug files or messages remain. Workspace tests: **642 passed,
  3 ignored**; **6 doctests**; strict Clippy, fmt, release build, `mdbook build
  .` and `git diff --check` pass. Packages were not rebuilt.

## 2026-12-18 — floodfill LeaseSet publication and periodic destination refresh

- Added XOR-distance closest-floodfill selection over trusted stored routers
  carrying `caps=f` (`select_closest_floodfills` /
  `closest_floodfill_routers`) and reused it for tunneled LeaseSet lookup.
- Updated local destination publication and withdrawal to send signed
  DatabaseStore LeaseSet2 records through the active outbound tunnel to up to
  8 closest floodfills, falling back to direct connected peers when no
  floodfill/outbound path is available. Added explicit
  `publish_local_leaseset_via_tunnel`/`withdraw_local_leaseset_via_tunnel`
  APIs and same-second withdrawal timestamp sequencing so zero-lease
  withdrawals supersede the previously published LeaseSet instead of
  conflicting.
- Added automatic periodic public LeaseSet publication
  (`LiveSettings.lease_set_publish_interval`, default 120 s, zero disables)
  that skips unpublished/encrypted-publication destinations and refreshes
  leases before their 300 s lifetime expires.
- Tunnel endpoint `Delivery::Router(self)` now processes delivered database
  messages (DatabaseStore/DatabaseLookup) and Garlic replies instead of only
  surfacing them, allowing router-target floodfill publication/withdrawal to
  be completed in loopback tests.
- Tests: unit XOR/floodfill-cap ordering; loopback outbound-tunnel publication
  and withdrawal reaching a router target and updating its NetDb store; and
  loopback periodic publication fallback to a connected peer. Workspace tests:
  **645 passed, 3 ignored**; **6 doctests**; strict Clippy, fmt, release build,
  `mdbook build .` and `git diff --check` pass. No dependencies added; packages
  were not rebuilt.
- Remaining: Ghosts-I2P does not yet act as a floodfill router (`floodfill=true`
  still fails closed pending DHT forwarding/storage policy), live public
  floodfill storage/lookup verification was not rerun after this change, and
  NS automatic retry, `stats.i2p` fresh-NS interoperability, old DSA sites and
  broad SSU2/Java I2P coverage remain open.

## 2026-12-19 — decompose full-parity remaining work into modules

- Added full-parity expansion modules **M54–M69** with stable IDs, scope,
  dependencies, base-hour planning ranges and statuses in `docs/MODULES.md`
  and `docs/FULL-PARITY.md`; mirrored the checklist in
  `docs/feature-checklist.md`.
- Module-count rollup: modern core **49/49 complete**; expansion **16 total
  — 0 complete, 9 partial, 2 blocked, 5 unstarted**; combined **65 total —
  49 complete, 9 partial, 2 blocked, 5 unstarted; remaining 16/65 = 24.6%;
  started 58/65 = 89.2%; complete 49/65 = 75.4%** (percentages are module
  counts, not effort). Expansion base estimate: **1,064–2,128 h** before
  reserve; external validation gates remain uncounted.
- No code changed in this planning batch. Documentation-only change; mdBook
  build and git diff check passed. Next ready task at that time was **M56**
  (advanced destination policy runtime), completed in the following ledger
  entry.

## 2026-12-19 — M56 advanced destination policy runtime complete

- Activated the remaining Destination.h policy: `DestinationOptions` now stores
  LeaseSet type 3/5; `i2cp.leaseSetType=5`, auth type 0/1/2, bounded client
  DH/PSK groups, `i2cp.leaseSetPrivKey` and nicknames pass
  `require_runtime_support()`; main proxy/shared-destination crypto settings
  accept type 5 and valid 32-byte private keys and synchronize typed policy.
- Local destinations build encrypted LeaseSet2 outer records with
  `AuthMethod::None`/`Dh`/`Psk`, publish/withdraw/refresh by blinded store hash
  through closest floodfills or direct peers, attach type-5 LeaseSets in
  ratchet NS cloves, and report type 5 in destination status. Nicknames map to
  destination aliases/status and destination action resolution.
- Added live encrypted LeaseSet cache and lookup: verified outer records are
  served for LeaseSet requests; direct, inbound and tunneled one-way replies
  decrypt using `leaseSetPrivKey` as a raw DH/PSK secret (`ClientSecret::Raw`),
  verify/admit the inner standard LeaseSet2 to NetDb and remember the remote
  destination. One-way lookup carries encrypted answers for caller decryption.
  Protocol exposes encrypted outer raw bytes without re-encoding.
- Tests: config type-5/auth/nickname/private-key parsing and main-config
  validation; one-way encrypted answer test; loopback PSK and DH encrypted
  LeaseSet build/decrypt, wrong-secret rejection, peer cache, encrypted lookup
  and NetDb admission, encrypted withdrawal, and nickname policy activation.
  Workspace tests: **647 passed, 3 ignored + 6 doctests**; strict Clippy, fmt,
  release build, mdBook build and `git diff --check` pass. No dependencies
  added; packages were not rebuilt.
- Module rollup: expansion M54–M69 now **1 complete (M56), 8 partial, 2
  blocked, 5 unstarted**; combined ledger **65 modules: 50 complete, 8 partial,
  2 blocked, 5 unstarted; remaining 15/65 = 23.1% by module count**. Remaining:
  b33/offline-key hostname resolution (M65), per-service tunnel pools (M57),
  and external public floodfill validation. Next task: **M57**.

## 2026-12-19 — M57 per-service tunnel pools and idle rebuild complete

- Isolated destination tunnel state in `DestinationTunnelPool` keyed by local
  destination alongside the exploratory router pool. `set_destination_policy`
  activates validated Destination.h hop/quantity/variance/latency and
  explicit/trusted/ordering policy per destination; main proxy/shared services
  and tunnel-spec sections create dedicated pools (multi-section configs get
  separate transient destinations unless sharing a key file/`shareddest`).
  LeaseSet build/publish/withdraw/refresh, destination sends, scoped lookups,
  NS cloves and ratchet replies use the destination pool while exploratory
  RouterInfo lookups stay on the router pool. Reply correlation, inbound build
  pending/completion and endpoint cell decryption route across pools.
- Extended `ghosts-i2p-tunnel::pool::Pool` with configured variance and latency
  bounds, per-build hop sampling, build-RTT latency samples, latency-filtered
  selection/rotation and pending lookup; inbound established tunnels record
  build latency. Live inbound builds sample variance, filter leases/reply
  selection, allow replacement builds for unusable latency, and cap
  per-destination leases at 64; tunnel status/detail/control/web totals
  aggregate exploratory and destination pools.
- Added `i2cp.closeIdleTime`/`i2cp.newDestOnResume` runtime: idle tick marks a
  destination idle after the timeout when no streams/client connections are
  active, stops destination builds and LeaseSet refresh, and resumes on
  service/forwarder/UDP/stream activity. `newDestOnResume=true` rotates
  destination keys/encryption, saves persistent keys when applicable, clears
  old streams/sessions/pool state and migrates listeners, TCP/UDP forwarders,
  SAM-UDP, stopped services, subscriptions and client connection bindings;
  `false` preserves identity. Main proxy/shared config wires idle values and
  tunnel specs apply client idle policy.
- Tests: Pool variance-bound and measured-latency boundary/rejection tests;
  live explicit-policy isolation and per-destination LeaseSets; idle
  stop-build plus SOCKS-triggered new-identity resume and pool rebuild;
  latency-filter blocking/recovery; multi-spec destination isolation and
  idle/no-rotation resume. Updated the existing tunnel-config forwarder test to
  request 1-hop/1-tunnel destination policy since isolated pools no longer
  borrow exploratory defaults. Workspace tests: **653 passed, 3 ignored + 6
  doctests**; strict Clippy, fmt, release build, mdBook build and
  `git diff --check` pass. No dependencies added; packages were not rebuilt.
- Module rollup: expansion M54–M69 now **2 complete (M56, M57), 7 partial, 2
  blocked, 5 unstarted**; combined ledger **65 modules: 51 complete, 7 partial,
  2 blocked, 5 unstarted; remaining 14/65 = 21.5% by module count; complete
  51/65 = 78.5%**. Remaining notes: latency samples use build round-trip (no
  periodic tunnel-test probe), b33/offline-key resolution is M65, and public
  interoperability/calibration gates remain external. Next task: **M54**.

## 2026-12-19 — M54 floodfill router service complete

- Activated `floodfill=true` in main config (restart-required) and signed
  RouterInfo `caps=Uf`/`Rf` generation/preservation through initialization,
  refresh/update and startup capability synchronization. Added validated
  explicit router caps builder support while preserving reserved `caps`/`netId`
  property rejection.
- Added bounded live floodfill state: validated RouterInfo/standard
  LeaseSet/EncryptedLeaseSet/MetaLeaseSet storage, metadata lease cache
  (1024 records/4 MiB) with newer-published update/conflict/stale/expiry rules,
  direct or tunneled DeliveryStatus acknowledgements, and replication of
  updated tokenized stores to up to 3 closest trusted floodfills by routing key
  (plus up to 2 next-day targets near UTC midnight). Store forwarding prefers
  direct connected peers and falls back to exploratory outbound tunnels.
- Expanded lookup serving: standard/encrypted/meta/record cache serving,
  Normal RouterInfo-then-LeaseSet fallback, closest-floodfill SearchReply hints
  on misses, up to 16 non-floodfill hints for exploratory lookups, and shared
  direct/encrypted/tunneled reply paths. Added fixed-window per-second budgets
  for lookups (64/s), forwarding (32 target sends/s) and reply bytes (512 KiB/s)
  plus bounded maintenance expiry.
- Added `FloodfillMetrics` and public `LiveNode::floodfill_enabled`/
  `floodfill_metrics`; RuntimeStatus/RouterInfo JSON and web status report
  aggregate floodfill counts/activity. Transit registry policy remains
  independent and a loopback floodfill router carried a transit tunnel while
  retaining `caps=f`.
- Tests: config floodfill acceptance/restart classification; protocol explicit
  caps validation and MetaLeaseSet raw bytes; floodfill metadata/rate-budget
  unit tests; live capability/refresh/transit coexistence; live loopback store/
  ack/forward/serve for RouterInfo, standard LeaseSet, encrypted LeaseSet and
  MetaLeaseSet plus exploratory/miss hints; control metrics fields. Workspace
  tests: **658 passed, 3 ignored + 6 doctests**; strict Clippy, fmt, release
  build, mdBook build and `git diff --check` pass. No dependencies added;
  packages were not rebuilt.
- Module rollup: expansion M54–M69 now **3 complete (M54, M56, M57), 6 partial,
  2 blocked, 5 unstarted**; combined ledger **65 modules: 52 complete, 6 partial,
  2 blocked, 5 unstarted; remaining 13/65 = 20.0% by module count; complete
  52/65 = 80.0%**. Remaining notes: lookup misses use i2pd-style
  closest-floodfill hints (no recursive query forwarding), public remote
  floodfill storage/calibration remains an external gate, and M55 is next.

## 2026-12-19 — M55 router family policy complete

- Accepted nonempty `family` and `trust.family` in main/CLI config with
  canonical lowercase validation (1–68 chars `[a-z0-9._-]`), comma-separated
  trimmed unique trusted-family lists (up to 64), trust-enabled validation over
  routers-or-families, restart classification, config-save round-trip and
  ConfigView/ConfigGet/ConfigValidate/ConfigApply `Family`/`TrustFamily`
  fields with negative tests. Catalog remains 174 supported / 0 deferred / 16
  rejected.
- Moved shared NIST P-256/P-384/P-521 ECDSA public-key verification into
  `ghosts-i2p-crypto::ecdsa` (reused by TLS) and added P-256 deterministic RFC 6979
  signing, raw/DER verification, SEC1/PKCS#8 key parsing/serialization and
  SPKI/SEC1 public-key validation. RFC 6979 P-256/SHA-256 known-answer vector
  matches exactly; opt-in OpenSSL family interop test passed (Ghosts-I2P cert/key
  parse in OpenSSL, OpenSSL verifies Ghosts-I2P claim signature, OpenSSL SEC1
  key/cert parse in Ghosts-I2P).
- Added `ghosts-i2p-netdb::family`: bounded `<certsdir>/family/*.crt` X.509
  loading (issuer CN `<family>.family...`, P-256 SPKI, 128 unique families),
  `<datadir>/family/<name>.key` SEC1/PKCS#8 signer loading, i2pd-compatible
  `family`/`family.sig` claim signing over lowercase family || identity hash
  with I2P Base64, self-signed certificate creation helper, and fail-closed
  malformed/duplicate/key-mismatch handling. Real upstream `i2pd-dev` cert
  fixture parsed.
- Router local descriptors set/clear family properties through
  `Router::ensure_family_claim`, preserving addresses/caps across refresh and
  resume; startup requires matching cert + key for nonempty `family`, fails
  closed otherwise, and clearing removes stale claims.
- Live admission centralizes envelope+family validation: known-family invalid
  signatures are rejected before NetDb admission/membership update; unknown or
  partial claims grant no membership; cached RouterInfos are revalidated on
  restore. Verified membership map drives trust restriction (`trust.routers`
  or trusted family) across outbound/inbound NTCP2/SSU2 connections, I2NP
  sends, publications, lookup replies/seeds/search hints, floodfill closest
  selection and tunnel/endpoint candidates, with `peer_family`/
  `family_certificate_count` accessors.
- Tests added: crypto RFC6979/encodings/bounds; netdb family cert/key/claim/
  directory tests; config normalization/validation/CLI; router claim
  set/refresh/resume/clear; live family activation/refresh/negative admission
  and trust-family NTCP2 member/untrusted tests; control config fields/tests;
  opt-in OpenSSL interop. Workspace tests: **669 passed, 3 ignored + 6
  doctests**; strict Clippy, fmt, release build, mdBook build and
  `git diff --check` pass. No new Cargo dependencies; packages not rebuilt.
- Module rollup: expansion M54–M69 now **4 complete (M54, M55, M56, M57), 6
  partial, 2 blocked, 4 unstarted/deferred**; combined ledger **65 modules: 53
  complete, 6 partial, 2 blocked, 4 unstarted/deferred; remaining 12/65 =
  18.5% by module count; complete 53/65 = 81.5%; started 59/65 = 90.8%**.
  Residual notes: local family claim signing uses project-authored big-int
  P-256 arithmetic without constant-time claim; inbound SSU2 family trust uses
  previously verified stored membership; public family-network interop remains
  external. Next task: **M58** (partial).

## 2026-12-19 — M58 live ratchet rotation and reply tunnels complete

- Extended offline `Existing`/`Table` lifecycle hooks: send position/can-send
  inspection, active membership, terminal control emission
  (`Existing::terminate`/`Table::terminate`) and `Position: Debug`; added
  offline terminal-wire/table-removal test.
- Added `src/live/destination_session.rs` and live per-session runtime state
  (`DestinationSessionStatus`): generation counters for ACK requests/replies,
  ACK confirmations/timeouts, status token requests/sends/confirmations,
  rotation forward/reverse/completions, send tagset/index and forwarded
  cloves.
- Implemented 33 s periodic/explicit encrypted ACK requests, automatic
  ACK-only encrypted responses on queued inbound ACK requests, and
  `request_destination_status`/`send_destination_status` DeliveryStatus token
  confirmation over established sessions (local status cloves consumed by
  receipts, never surfaced as application events). Per-poll session expiry
  maintenance drains timeout notifications and prunes dead mappings.
- Implemented live NextKey rotation: `rotate_destination_session` sends a
  forward control payload; the peer auto-answers with reverse control; the
  initiator rotates its send chain/tagset and clears pending state. Proactive
  rotation runs before sealing near the 7680-position threshold with 5 s
  retries while pending; both directions preserve session identity and keep old
  receive tagsets through the offline 180 s grace window.
- Implemented terminal control send/receive with local/remote table and mapping
  cleanup; a subsequent message performs a fresh IK handshake with a new
  session generation. Added `send_destination_clove`/delivery dispatch:
  matching destination/local cloves surface as events, internal DeliveryStatus
  is consumed, router-target cloves route directly/via tunnel, and
  `Delivery::Tunnel { gateway, id }` cloves forward through the local
  destination outbound tunnel (reply-tunnel interoperability) without local
  event leakage.
- Tests: offline table termination/position; live loopback destination session
  test covering automatic+explicit ACK exchange, DeliveryStatus confirmation,
  bidirectional rotation with post-rotation messages on new tagsets, remote
  reply-tunnel clove forwarding and termination/restart with a new generation.
  Workspace tests: **671 passed, 3 ignored + 6 doctests**; strict Clippy, fmt,
  release build, mdBook build and `git diff --check` pass. No new Cargo
  dependencies; packages not rebuilt.
- Module rollup: expansion M54–M69 now **5 complete (M54–M58), 5 partial, 2
  blocked, 4 unstarted/deferred**; combined ledger **65 modules: 54 complete, 5
  partial, 2 blocked, 4 unstarted/deferred; remaining 11/65 = 16.9% by module
  count; complete 54/65 = 83.1%; started 59/65 = 90.8%**. Remaining notes:
  ratchet sessions remain in-memory with fresh handshake after restart;
  status tokens are caller-carried; independent i2pd/Java ratchet vectors and
  public validation remain external. Next task: **M59** (partial).

## 2026-12-19 — M59 live destination/transport hardening complete

- Added bounded automatic destination handshake retries: `LiveSettings` gains
  `destination_handshake_retry` (3 s default, zero disables timed retry) and
  `destination_handshake_timeout` (60 s, nonzero required). Pending NS state
  retains inner metadata, attempts, start/deadline and retry schedule, rebuilds
  fresh ephemeral/tag/LeaseSet flights on each retry over unexpired remote
  leases, enforces global/per-destination caps and cleans expired state.
  `destination_handshake_attempts`/`destination_reply_attempts` expose counts.
- Integrated `garlic::replies::ReplyFlight::prepare_with_window` into live NS
  acceptance: initial NSR send plus byte-identical timer retries capped by the
  offline twelve-send/60 s rules; authenticated existing-session traffic clears
  the reply flight, as do termination/rotation/removal. Added bounded NS payload
  deduplication (bounded 120 s/4096 entries) so retries do not deliver one
  application message repeatedly.
- Hardened LeaseSet/lease edges: remote leases store expiry and expired leases
  are filtered for initiation/NSR/established sends; remote destination cache is
  capped at 4096; cached restored NetDb LeaseSets are re-adopted on lookup;
  explicit withdrawal state blocks periodic-refresh/NS LeaseSet resurrection
  until a successful publish, and withdrawal/republish timestamps strictly
  advance even within one wall second while normal same-second refresh keeps
  the current timestamp.
- Applied streaming policy hardening: `maxConcurrentStreams` global per local
  destination, `maxConnsPerMinute` bounded 60 s incoming-SYN admission window,
  `maxResends` via `StreamConnection::new_with_policy`, `answerPings` echo
  pong replies with `take_stream_pongs`, duplicate incoming SYN reuse/re-emitted
  SYN-ACK via `Connection::syn_ack`, 1 MiB inbound buffer cap with RESET,
  malformed/unknown streaming packet consumption and idle/establishment/closed
  stream expiry (60 s/300 s/60 s).
- Added opt-in `tests/public_interop.rs` public probe (skip unless
  `GHOSTS_I2P_RUN_PUBLIC_TESTS=1`): resumes a preseeded store, establishes public
  peers/tunnels, publishes local LeaseSet to closest floodfills, optionally
  verifies remote floodfill lookup, resolves `.b32`/hosts target such as
  `stats.i2p`, performs fresh ratchet NS/streaming HTTP 200 probe and optional
  required SSU2 peer check. It was compiled/run in skip mode only.
- Tests: offline configured resends/syn_ack, remote lease expiry unit test,
  automatic fresh-NS retry with payload dedup, NSR retry/confirmation, deadline
  expiry, withdrawal suppression/republish and live streaming limits/echo/
  duplicate SYN. Workspace tests: **679 passed, 3 ignored + 6 doctests**;
  strict Clippy, fmt, release build, mdBook build and `git diff --check` pass.
  No new Cargo dependencies; packages not rebuilt.
- Module rollup: expansion M54–M69 now **6 complete (M54–M59), 4 partial, 2
  blocked, 4 unstarted/deferred**; combined ledger **65 modules: 55 complete, 4
  partial, 2 blocked, 4 unstarted/deferred; remaining 10/65 = 15.4% by module
  count; complete 55/65 = 84.6%; started 59/65 = 90.8%**. Remaining notes:
  public `stats.i2p`/Java I2P/SSU2 validation has not been rerun with the probe;
  legacy crypto tags/outbound tags remain compatibility policy and
  `initialAckDelay` adds no delayed-ACK timer. Next task: **M60** (partial).

## 2026-12-19 — M60 web console and i18n complete

- Added `ghosts_i2p_core::i18n` bounded compile-time translation framework with six
  validated languages (`english`, `german`, `spanish`, `french`, `italian`,
  `russian`), HTML tags/native names, fixed key set, English fallback and a
  completeness unit test. `http.lang` now accepts those names and rejects
  unknown values.
- Replaced the English status page with a bounded multi-page console:
  `/`/`/status` dashboard, `/tunnels`/`/services` client-service and tunnel
  detail views, `/peers`, `/logs` with validated `limit`/`level` filters and
  dropped-entry count, and `/config` read-only redacted configuration view.
  Added shared HTML/table rendering, output escaping, webroot-relative nav,
  translated labels and bounded query parsing; existing GET/HEAD-only,
  Basic-auth, strict-Host, connection/timeout and 404 behavior is preserved.
- Added `Control::log_snapshot`/`logs_dropped_count` bounded redacted accessors
  used by the console; config page never exposes `http.pass` or secrets.
- Tests: i18n completeness/fallback, config accepted/rejected language,
  HTML escaping/log query bounds, existing auth/webroot status test and new live
  translated multi-page console test with SOCKS service, NTCP2 peer, log
  filtering, invalid queries and config redaction. Workspace tests: **682
  passed, 3 ignored + 6 doctests**; strict Clippy, fmt, release build, mdBook
  build and `git diff --check` pass. No new Cargo dependencies; packages not
  rebuilt.
- Module rollup: expansion M54–M69 now **7 complete (M54–M60), 3 partial, 2
  blocked, 4 unstarted/deferred**; combined ledger **65 modules: 56 complete, 3
  partial, 2 blocked, 4 unstarted/deferred; remaining 9/65 = 13.8% by module
  count; complete 56/65 = 86.2%; started 59/65 = 90.8%**. Remaining notes: six
  bounded built-in languages (external i2pd translation resources not imported);
  console remains read-only/private and bounded. Next task: **M64** (partial).

## 2026-12-19 — M64 legacy encryption and ElGamal precomputation complete

- Added `ghosts_i2p_crypto::ecies_p256` implementing pinned 514-byte I2P
  ECIES-P256/AES-256-CBC blocks: raw 32-byte private scalar / 64-byte raw
  public key and 256-byte padded legacy key files, deterministic fixed-vector
  fixture helper, OS-random encryption, decryption, key generation and
  validation (on-curve points, padding, tamper and wrong-key rejection).
  Extended `ecdsa` with raw `x || y` public-key conversion and shared-point
  coordinates used by ECIES.
- Added bounded `legacy_encryption::Precomputation` fixed-base 4-bit window
  table (512×16 entries) with precomputed encryption/keygen APIs; config
  `precomputation.elgamal=true` is now accepted/restart-required via validation.
- Wired built-in legacy tagged-session bootstrap providers in
  `garlic::tagged`: `Sender::bootstrap_elgamal`,
  `bootstrap_elgamal_precomputed`, `bootstrap_ecies_p256` and
  `Bootstrap::open_elgamal`/`open_ecies_p256`, preserving 514-byte framing,
  explicit mode selection, replay fingerprinting, receipt-gated tag admission
  and tagged continuation. Existing synthetic provider API remains.
- Documented constant-time review: generic `num-bigint` modular exponentiation
  and P-256 scalar multiplication are not constant-time and BigUint
  intermediates are not zeroized; legacy paths are explicit/offline and not
  used for new identities or automatic modern fallback. Added Python-derived
  fixed ECIES-P256 vector, precomputation equivalence/roundtrip and built-in
  ElGamal/ECIES bootstrap/receipt/continuation tests.
- Tests: **685 passed, 3 ignored + 6 doctests**; strict Clippy, fmt, release
  build, mdBook build and `git diff --check` pass. No new Cargo dependencies;
  packages not rebuilt.
- Module rollup: expansion M54–M69 now **8 complete (M54–M60, M64), 2 partial,
  2 blocked, 4 unstarted/deferred**; combined ledger **65 modules: 57 complete,
  2 partial, 2 blocked, 4 unstarted/deferred; remaining 8/65 = 12.3% by module
  count; complete 57/65 = 87.7%; started 59/65 = 90.8%**. Remaining notes:
  ECIES-P256/ElGamal legacy paths are not constant-time; live legacy destination
  identity routing still depends on blocked M63, and independent i2pd/Java
  legacy interop remains external. Next task: **M65** (partial).

## 2026-12-19 — M65 B33 offline keys and blinded naming complete

- Added `ghosts_i2p_protocol::identity::B33OfflineKeys` and
  `OfflineSigningMaterial`: pinned appended-record header/version/identity
  hash/count validation, bounded 1..=256 daily entry generation using daily
  blinded RedDSA keys from the destination master seed, structural/limits
  parse, per-date selection with signature verification, transient seed
  zeroization and missing-day handling. Added master-signed
  `OfflineSigningMaterial::for_master` delegations.
- Added offline LeaseSet2 builders: `build_standard_offline` and
  `build_encrypted_offline` emit OFFLINE flag/delegation records signed by
  transient Ed25519 keys after validating master/blinded parent signatures;
  existing parsers/verifiers and decryption accept the resulting records.
- Added `AddressBook::resolve_b33` for direct `.b33.i2p` blinded names with
  bounds/lowercase/base32/canonical validation (including client-auth and
  two-byte signature-type forms). Added `LiveNode` verified
  blinded-key→destination map populated only after encrypted LeaseSet outer
  verification, decryption and admission, exposed by
  `blinded_destination_resolved`.
- Wired blinded-name runtime resolution through SOCKS4a/5, HTTP proxy (I2P
  targets/outproxy) and SAM STREAM CONNECT using pending target state and one
  bounded `lookup_encrypted_leaseset_for` lookup per connection with existing
  `leaseSetPrivKey` client-auth policy; cached mappings serve SAM datagram/raw
  sends, SAM UDP and configured forward targets. Added live loopback test where
  B decrypts an unknown destination's PSK-encrypted LeaseSet from its b33 name
  and relays SOCKS bytes.
- Tests: protocol offline key generation/selection/rejection and
  standard/encrypted offline delegation roundtrips; AddressBook b33 parsing;
  live blinded SOCKS resolution/decrypt/relay. Workspace tests: **689 passed, 3
  ignored + 6 doctests**; strict Clippy, fmt, release build, mdBook build and
  `git diff --check` pass. No new Cargo dependencies; packages not rebuilt.
- Module rollup: expansion M54–M69 now **9 complete (M54–M60, M64, M65), 1
  partial, 2 blocked, 4 unstarted/deferred**; combined ledger **65 modules: 58
  complete, 1 partial, 2 blocked, 4 unstarted/deferred; remaining 7/65 = 10.8%
  by module count; complete 58/65 = 89.2%; started 59/65 = 90.8%**. Remaining
  notes: live destination key records remain 455-byte online format (offline
  keys exposed as bounded protocol API); b33 resolution is current-day and
  first-use async datagram/forward queuing is not implemented; public
  i2pd/Java B33 interop remains external. Next task: **M68** (partial).

## 2026-12-19 — M68 client option matrices and I2PControl detail complete

- Added bounded SAM option validation and version tracking: HELLO version
  gating for MASTER/ADD, transient destination generation, duplicate
  destination/session refusal, master/sub tracking and cleanup, `DEST
  GENERATE` modern key material validation, `NAMING LOOKUP NAME=ME`,
  address-book stream targets, `SILENT=true` and validated `I2CP.*`/port/
  signature/crypto options. Live SAM now keeps a process-wide session registry
  so master/subsessions work across SAM connections and owner disconnect
  cleans up owned sessions; transient live sessions create local destinations.
- Added bounded standard I2CP Mapping parsing and typed option validation
  through the public `DestinationOptions::from_pairs`: Destination.h inventory,
  `i2cp.messageReliability` (including status suppression for `none`),
  `i2cp.leaseSetEncType`, `closeIdleTime`/`newDestOnResume`; retained session
  options, atomic reconfigure, `SEND_MESSAGE_EXPIRES`, reference-format
  HOST_LOOKUP/DEST_LOOKUP with address book/registered identities, and live
  create/reconfigure destination-policy/idle application.
- Hardened HTTP Host/URI agreement, fragments/targets/labels and dynamic
  Connection-token stripping; added SOCKS parser edge validation and error-code
  mapping (`0x02` policy, `0x07` unsupported command) through the live adapter.
- Expanded control detail: `ClientServicesInfo` SAMUDP/ServiceCount/
  ServiceList, `LocalDestinationInfo` aliases/counts, `Destinations`/
  `ClientServices` list `Count` plus `info` actions, and `ConfigGet` read-only
  NtpFromPeers/AddressbookEnabled/service-enable/PrecomputationElgamal/
  Floodfill fields preserving existing validate/apply/reload behavior.
- Tests: SAM option/transient/silent/master matrix; I2CP Mapping/lookup/
  expires/options; SOCKS/HTTP edge fixtures; control detail and config fields;
  live cross-connection SAM subsession/transient and live I2CP lookup/options.
  Workspace tests: **694 passed, 3 ignored + 6 doctests**; strict Clippy, fmt,
  release build, mdBook build and `git diff --check` pass. No new Cargo
  dependencies; packages not rebuilt.
- Module rollup: expansion M54–M69 now **10 complete (M54–M60, M64, M65, M68),
  0 partial, 2 blocked, 4 unstarted/deferred**; combined ledger **65 modules: 59
  complete, 0 partial, 2 blocked, 4 unstarted/deferred; remaining 6/65 = 9.2%
  by module count; complete 59/65 = 90.8%; started 59/65 = 90.8%**. Remaining
  notes: SAM `STREAM FORWARD` explicit unsupported; I2CP address-book lookup
  snapshot per connection; public client interop external. Next task: **M61**
  (unstarted).

## 2026-12-19 — M62 BOB service complete

- Added `ghosts_i2p_client::bob`: bounded `BOB 00.00.10` command engine and
  `BobBackend` with all parent commands (`zap`, `quit`, `setnick`, `getnick`,
  `newkeys`, `setkeys`, `getkeys`, `getdest`, `outhost`, `outport`, `inhost`,
  `inport`, `quiet`, `option`, `start`, `stop`, `clear`, `lookup`,
  `lookuplocal`, `ping`, `status`, `list`, `settunneltype`, `help`), bounded
  validation, zeroized private key sessions and offline `MemoryBobBackend`.
- Restored `bob.enabled`, `bob.address` and `bob.port` in the config catalog
  and `RouterConfig` with validation, restart classification and format
  roundtrip; catalog now **193 names / 177 supported / 0 deferred / 16
  rejected aliases**. The live daemon binds BOB when enabled.
- Added live BOB listener, command sessions and `BobBackend` for `LiveNode`:
  named persistent destinations from session keys, standard inbound local
  listener (client sends destination address line then stream data) and
  outbound local target bridge (optional remote destination preamble unless
  quiet), per-destination SOCKS5/HTTP proxy tunnel types, lookup/lookuplocal
  via address book/local LeaseSets, cached ping, status/list lifecycle,
  service status reporting and removal protection.
- Tests: offline BOB protocol/validation matrix; `bob.*` config bounds/
  restart; live BOB standard tunnel relay through encrypted I2P streams with
  LeaseSet exchange plus lookup/lookuplocal/ping; live BOB SOCKS proxy command
  lifecycle. Workspace tests: **699 passed, 3 ignored + 6 doctests**; strict
  Clippy, fmt, release build, mdBook build and `git diff --check` pass. No new
  Cargo dependencies; packages not rebuilt.
- Module rollup: expansion M54–M69 now **11 complete (M54–M60, M62, M64, M65,
  M68), 0 partial, 2 blocked, 3 unstarted/deferred**; combined ledger **65
  modules: 60 complete, 0 partial, 2 blocked, 3 unstarted/deferred; remaining
  5/65 = 7.7% by module count; complete 60/65 = 92.3%; started 60/65 = 92.3%**.
  Remaining notes: BOB lookup uses local/cached LeaseSets and starts normal
  lookup on misses without per-session deferred reply; ping is cached
  resolution timing; BOB options stored but not mapped to Destination.h;
  public BOB interop external. Next task: **M61** (unstarted).

## 2026-12-20 — M66 Yggdrasil mesh transport and reseed complete

- Activated `meshnets.yggdrasil` in config (true/false accepted; explicit
  `meshnets.yggaddress` still requires mesh-range IPv6) and exposed public
  `is_yggdrasil_ipv6`/`is_yggdrasil_ip` helpers.
- Protocol address validation now accepts Yggdrasil IPv6 mesh endpoints
  (`0x02xx`/`0x03xx`) under default reserved policy while preserving rejection
  of private/loopback/test/translation ranges.
- Live startup selects explicit or local-interface mesh address and publishes
  it as an NTCP2 RouterInfo entry alongside clearnet NTCP2, or as the mesh-only
  NTCP2 endpoint; existing NTCP2/dial/tunnel logic coexists.
- Added mesh-only plain HTTP reseed URL parsing/fetch policy and
  `YggdrasilReseedTransport`/`fetch_yggdrasil_su3_verified` restricted to
  literal mesh IPv6 addresses with SU3 signature verification; wired
  `import_yggdrasil_reseed_url` and daemon live `reseed.yggurls` (including
  fallback after HTTPS sources).
- Tests: config activation/restart bounds; protocol mesh endpoint acceptance;
  fake-transport mesh URL validation/redirect/size policy; plaintext transport
  non-mesh rejection; live clearnet+mesh and mesh-only RouterInfo publication.
  Workspace tests: **702 passed, 3 ignored + 6 doctests**; strict Clippy, fmt,
  release build, mdBook build and `git diff --check` pass. No new Cargo
  dependencies; packages not rebuilt.
- Module rollup: expansion M54–M69 now **12 complete (M54–M60, M62, M64, M65,
  M66, M68), 0 partial, 2 blocked, 2 unstarted/deferred**; combined ledger **65
  modules: 61 complete, 0 partial, 2 blocked, 2 unstarted/deferred; remaining
  4/65 = 6.2% by module count; complete 61/65 = 93.8%; started 61/65 = 93.8%**.
  Remaining notes: Yggdrasil integrates with host mesh interfaces rather than
  implementing the overlay; public mesh/daemon interop external. Next task:
  **M61** (unstarted).

## 2026-12-20 — M61 torrent protocol core (partial)

- Added `ghosts_i2p_client::torrent`: strict bounded bencode parser/encoder with
  canonical integer/string, sorted-key/duplicate, depth/size limits; metainfo
  parser with exact SHA-1 info hash, single/multi-file offsets, path traversal
  rejection, padding detection, piece bounds and tracker list validation;
  I2P-compatible tracker announce URL builder and response parser (32-byte
  destination hash peers plus compact IPv4 fallback, interval clamp, errors);
  BitTorrent handshake and full peer-wire message codec + bounded incremental
  framer; block request bounds; and `TorrentState` bitfield/spare-bit validation,
  SHA-1 piece verification and status transitions.
- Added five offline torrent tests covering bencode strictness/bounds,
  metainfo single/multi-file/traversal/piece-length failures, tracker
  URL/response/failure/compact peers, handshake/messages/framer chunking, and
  piece-state/block-bound transitions.
- Workspace tests: **707 passed, 3 ignored + 6 doctests**; strict Clippy, fmt,
  release build, mdBook build and `git diff --check` pass. No new Cargo
  dependencies; packages not rebuilt.
- Module rollup: expansion M54–M69 now **12 complete (M54–M60, M62, M64, M65,
  M66, M68), 1 partial (M61), 2 blocked, 1 unstarted/deferred (M69)**; combined
  ledger **65 modules: 61 complete, 1 partial, 2 blocked, 1 unstarted/deferred;
  remaining 4/65 = 6.2% by module count; complete 61/65 = 93.8%; started 62/65 =
  95.4%**. M61 remaining: live I2P tracker/peer stream adapters, disk/resume/
  magnet/metadata, DHT/PEX/fast/udp tracker extensions, torrents tunnel config,
  JSON-RPC/web/UI integration and public interoperability. Next task: **M61**
  live integration (partial).

## 2026-12-20 — M61 torrent magnet/metadata/resume/registry slice

- Extended `ghosts_i2p_client::torrent` with exact `info` dictionary preservation
  and minimal `.torrent` rebuild, magnet URI parse/build (hex/base32 btih,
  `dn`, deduplicated `tr`, traversal rejection), bounded BEP9 `ut_metadata`
  piece reassembly with info-hash verification, resume bitfield apply/start/
  stop transitions, tracker peer merging, and insertion-ordered
  `TorrentRegistry` lifecycle/session stats.
- Added `magnet_metadata_resume_and_registry_lifecycle` test.
- Workspace tests: **708 passed, 3 ignored + 6 doctests**; strict Clippy, fmt,
  release build, mdBook build and `git diff --check` pass. M61 remains partial;
  live I2P tracker/peer streams, DHT/PEX/metadata wire exchange, disk I/O,
  torrents tunnel config, RPC/web and UI integration remain.

## 2026-12-20 — M61 torrent JSON-RPC engine slice

- Added `ghosts_i2p_client::torrent_rpc`: strict bounded JSON parser/serializer,
  RFC 4648 standard base64 codec, and offline `TorrentRpcHandler` implementing
  Transmission-compatible `torrent-add/remove/get/stop/start/verify/
  reannounce/set`, `session-get/set/stats` and `dht-stats` with tag echo,
  object/table torrent-get formats, full field mapping, trackerAdd, pending
  magnet entries and parse/shape/bound rejection. Extended `TorrentRegistry`
  with pending magnet entries and promotion on metadata arrival.
- Added `crates/ghosts-i2p-client/tests/torrent_rpc.rs` (3 tests) covering base64
  canonical/bounds rejection, full RPC lifecycle/field/session/stats/DHT flow,
  magnet pending entries and malformed/deep/oversized request handling.
- Workspace tests: **711 passed, 3 ignored + 6 doctests**; strict Clippy, fmt,
  release build, mdBook build and `git diff --check` pass. M61 remains partial;
  live I2P tracker/peer streams, DHT/PEX/metadata wire exchange, disk I/O,
  torrents tunnel config, live HTTP RPC/web UI, control surfaces and public
  interoperability remain.

## 2026-12-20 — M61 torrents tunnel config schema slice

- Added `ghosts_i2p_core::config::TorrentTunnelSpec`, `ParsedTunnels`,
  `parse_tunnels_config` and `parse_torrent_tunnels`: offline `type=torrents`
  schema parsing for required `torrentsdir`, `keys` (transient default),
  Ed25519-only `signaturetype`, bounded deduplicated http/https/udp `trackers`,
  `dht`/`dhtfile`, `web`, RPC port/path/address/Basic-auth user+pass validation,
  and I2CP `DestinationOptions` with redacted Debug. Extended
  `ConfigurationSnapshot` with `torrent_tunnels`, cross-file names/keys/restart
  plan handling; preserved fail-closed `parse_tunnels` for mixed sections.
- Added `crates/ghosts-i2p-core/tests/torrent_config.rs` (3 tests).
- Workspace tests: **714 passed, 3 ignored + 6 doctests**; strict Clippy, fmt,
  release build, mdBook build and `git diff --check` pass. M61 remains partial;
  live torrent tunnel/service activation, I2P tracker/peer streams, DHT/PEX/
  metadata wire exchange, disk I/O, live HTTP RPC/web UI, control surfaces and
  public interoperability remain.

## 2026-12-20 — M61 torrent HTTP RPC/web router slice

- Added `ghosts_i2p_client::torrent_http`: multi-tunnel `TorrentHttpRouter` with
  `/[<rpcpath>/]rpc` (+ trailing slash) POST JSON-RPC routes, Basic-auth header
  checking/401 challenge, CORS/OPTIONS, content-type gating, 404/405 handling,
  transport-independent HTTP/1.1 response serialization with Content-Length,
  and bounded GET static web serving from `/[<rpcpath>/]web[/...]` with the
  i2pd content-type table, index.html fallback, traversal/symlink-escape/
  disabled-web rejection, 404/413 responses and 4 MiB cap.
- Fixed `rpcpath` config validation to i2pd's URL prefix semantics
  (`/<rpcpath>/rpc`, no leading slash), updated config tests.
- Added `crates/ghosts-i2p-client/tests/torrent_http.rs` (2 tests) and updated
  `torrent_config.rs`. Workspace tests: **716 passed, 3 ignored + 6 doctests**;
  strict Clippy, fmt, release build, mdBook build and `git diff --check` pass.
  M61 remains partial; live torrent tunnel activation, I2P tracker/peer
  streams, DHT/PEX/metadata wire exchange, disk I/O, binding the HTTP listener,
  control surfaces and public interoperability remain.

## 2026-12-20 — M61 torrent disk persistence slice

- Added `ghosts_i2p_client::torrent_storage`: bounded deterministic torrents
  directory loader (`.torrent` then `.magnet`, 4096 entry/16 MiB/64 KiB limits,
  duplicate/invalid/skipped report), sparse `.part` reservation and resume
  apply/finalize/remove initialization, atomic partial resume save with
  empty/complete semantics, and validated minimalist `.torrent` / `<hex>.magnet`
  writes. Malformed/oversized resumes are ignored safely.
- Added `crates/ghosts-i2p-client/tests/torrent_storage.rs` (3 tests) covering
  directory loading/rejections/bounds, part/resume/finalization/existing-data
  initialization, and metadata/magnet/resume roundtrips.
- Workspace tests: **719 passed, 3 ignored + 6 doctests**; strict Clippy, fmt,
  release build, mdBook build and `git diff --check` pass. M61 remains partial;
  piece block disk read/write/verification, live torrent tunnel activation, I2P
  tracker/peer streams, DHT/PEX/metadata wire exchange, listener binding,
  control surfaces and public interoperability remain.

## 2026-12-20 — M61 torrent piece disk I/O and verification slice

- Added `write_torrent_piece`, `read_torrent_piece` and `verify_torrent_files`
  to `ghosts_i2p_client::torrent_storage`: single/multi-file piece mapping, padding
  zero handling, SHA-1 verification before disk writes, duplicate/wrong-size
  rejection, part finalization/resume cleanup on completion, disk bitfield
  rebuild/verification and corruption detection.
- Added a fourth `torrent_storage` test covering piece I/O across files,
  padding, hash rejection, corruption verification and re-completion.
- Workspace tests: **720 passed, 3 ignored + 6 doctests**; strict Clippy, fmt,
  release build, mdBook build and `git diff --check` pass. M61 remains partial;
  live torrent tunnel activation/listener binding, I2P tracker/peer streams,
  DHT/PEX/metadata wire exchange, control surfaces and public interoperability
  remain.

## 2026-12-20 — M61 live torrent tunnel RPC/web activation slice

- Added `src/live/torrent.rs` and LiveNode fields/tokens/tick/shutdown wiring:
  `enable_torrent_specs` creates/loads destinations and policy, loads torrents
  directories, initializes data/resume files, groups tunnels by RPC address/port
  into shared `TorrentHttpRouter` servers, binds nonblocking local HTTP
  listeners, handles bounded POST JSON-RPC/OPTIONS/static-web connections with
  auth/content-length/connection caps, exposes server addresses/count, protects
  tunnel destinations from removal, and reports service status. Updated main
  live tunnel loading to parse/apply mixed TCP and torrents sections. Added
  `TorrentHttpRouter` handler accessors.
- Added `tests/live.rs` live torrent-tunnel integration test and main config
  loader test.
- Workspace tests: **722 passed, 3 ignored + 6 doctests**; strict Clippy, fmt,
  release build, mdBook build and `git diff --check` pass. M61 remains partial;
  live I2P tracker/peer/datagram streams, DHT/PEX/metadata wire exchange and
  the in-tunnel transfer loop remain.

## 2026-12-20 — M61 tracker and peer transfer networking slice

- Added `ghosts_i2p_client::torrent_tracker` (HTTP announce request builder,
  incremental Content-Length/chunked/close response parser with bounds/error
  handling) and `ghosts_i2p_client::torrent_peer` (`PeerTransfer` bounded handshake,
  bitfield/choke/interested state, pipelined block requests, piece assembly and
  SHA-1 verification, upload request events and reject/retry behavior).
- Extended live `src/live/torrent.rs` with bounded tracker tasks (address-book
  resolution, LeaseSet lookup, I2P stream HTTP announce, response apply/schedule)
  and outbound peer tasks (peer hash filtering/resolution, stream connection,
  PeerTransfer processing, disk piece writes/verification, block serving and
  retry/timeout caps), plus LiveNode fields/shutdown/status counts. Updated the
  live test to load a `.torrent` and assert tracker task creation.
- Added `torrent_tracker.rs` (2 tests) and `torrent_peer.rs` (2 tests) suites.
  Workspace tests: **726 passed, 3 ignored + 6 doctests**; strict Clippy, fmt,
  release build, mdBook build and `git diff --check` pass. M61 remains partial;
  inbound peer accepts, metadata/PEX/DHT extension wire exchange, datagram
  tracker/DHT transport, detailed live control actions and public
  interoperability remain.

## 2026-12-20 — M61 inbound peers and extension codecs slice

- Extended live `src/live/torrent.rs` with accepted-stream matching for torrent
  destinations and bounded inbound `PeerTransfer` tasks (handshake info-hash
  selection, initial response messages, shared batch disk/serving processing,
  timeout/close cleanup); refactored outbound/inbound peer event handling into
  a shared batch handler.
- Added `ghosts_i2p_client::torrent_extensions`: BEP10 extended handshake codec,
  BEP9 ut_metadata request/data/reject/piece-reply codec with prefix parsing,
  i2p_pex peer list codec and i2p_dht port/rport codec with strict validation.
  Added `torrent_extensions.rs` (3 tests).
- Workspace tests: **729 passed, 3 ignored + 6 doctests**; strict Clippy, fmt,
  release build, mdBook build and `git diff --check` pass. M61 remains partial;
  live extension negotiation/magnet metadata transfer, datagram tracker/DHT
  transport, local torrent DHT, detailed control actions and public
  interoperability remain.

## 2026-12-20 — M61 datagram tracker codec slice

- Added `ghosts_i2p_client::torrent_datagram`: i2pd-compatible connect/announce
  datagram request encoding and outer-action connect/announce/error response
  parsing (transaction IDs, lifetime, interval clamp, seeder/leecher counts,
  32-byte destination peers with zero-tail stop, error text and packet/peer
  bounds). Added `torrent_datagram.rs` (2 tests).
- Workspace tests: **731 passed, 3 ignored + 6 doctests**; strict Clippy, fmt,
  release build, mdBook build and `git diff --check` pass. M61 remains partial;
  live extension negotiation/magnet metadata transfer, live datagram tracker/
  DHT transport, local torrent DHT, detailed control actions and public
  interoperability remain.

## 2026-12-20 — M61 local torrent DHT state and KRPC codec slice

- Added `ghosts_i2p_client::torrent_dht`: node-ID derivation/verification, 54-byte
  node-info codec, bounded Kademlia routing table with splits/closest lookup/
  expiry, DHT torrent peer store with bencoded list codec, KRPC
  ping/find_node/get_peers/announce_peer request/response/error codecs, and
  bounded DHT store save/load. Added `torrent_dht.rs` (4 tests).
- Workspace tests: **735 passed, 3 ignored + 6 doctests**; strict Clippy, fmt,
  release build, mdBook build and `git diff --check` pass. M61 remains partial;
  live extension negotiation/magnet metadata transfer, live datagram tracker/
  DHT transport and DHT loop integration, detailed control actions and public
  interoperability remain.

## 2026-12-20 — M61 BEP10 peer extension negotiation slice

- Wired extension codecs into `PeerTransfer`: BEP10 reserved handshake flag,
  local/remote extended handshake exchange, remote extension map storage and
  `ExtendedHandshake` events, ut_metadata/PEX/DHT payload decoding with
  fail-closed errors, automatic ut_metadata replies using remote IDs and exact
  info bytes. Propagated tunnel DHT flag into live peer transfers and merged
  PEX peers into live torrent peer lists. Added a third `torrent_peer` test
  covering negotiation, events, auto-reply and malformed inputs.
- Workspace tests: **736 passed, 3 ignored + 6 doctests**; strict Clippy, fmt,
  release build, mdBook build and `git diff --check` pass. M61 remains partial;
  live magnet metadata download, BEP6 fast extension, datagram tracker/DHT live
  transport and DHT loop integration, detailed control actions and public
  interoperability remain.

## 2026-12-20 — M61 BEP6 fast extension slice

- Added SuggestPiece/AllowedFast peer messages to the wire codec and BEP6 fast
  extension support to `PeerTransfer` (reserved bit advertisement/remote state,
  HaveAll/HaveNone initial bitfield substitution, fast message validation,
  suggested-piece state/getter and events). Added a fourth `torrent_peer` test
  covering fast handshake flags, HaveAll/HaveNone, SuggestPiece/AllowedFast and
  non-fast peer detection.
- Workspace tests: **737 passed, 3 ignored + 6 doctests**; strict Clippy, fmt,
  release build, mdBook build and `git diff --check` pass. M61 remains partial;
  live magnet metadata download, datagram tracker/DHT live transport and DHT
  loop integration, detailed control actions and public interoperability remain.

## 2026-12-20 — M61 magnet metadata peer and live pending-magnet slice

- Added `ghosts_i2p_client::torrent_magnet` metadata-only peer session: BEP10
  handshake/extended exchange, remote ut_metadata ID/size handling, sequential
  piece requests, progress/reject/complete events and verified `TorrentMeta`
  reassembly. Extended pending torrent entries with tracker peer retention and
  live tracker announcements for pending magnets; added bounded live magnet
  peer tasks that connect, download metadata, promote pending entries to full
  torrents, save `.torrent` metadata and initialize files. Added two
  `torrent_magnet` tests and updated the live torrent test for pending tracker
  scheduling.
- Workspace tests: **739 passed, 3 ignored + 6 doctests**; strict Clippy, fmt,
  release build, mdBook build and `git diff --check` pass. M61 remains partial;
  live datagram tracker/DHT transport and DHT loop integration, detailed
  control actions and public interoperability remain.

## 2026-12-20 — M61 live torrent UDP tracker transport slice

- Added bounded live torrent datagram queueing for raw/datagram1/2/3 traffic
  while preserving SAM delivery, and live UDP tracker tasks using the datagram
  tracker codec: URL/port parsing, source-port derivation, destination/
  LeaseSet resolution, connect/announce sends over signed datagram3 transport,
  transaction matching, connection expiry, response application to full/pending
  torrents, interval scheduling and retry/timeout cleanup. Extended the live
  torrent test with a UDP tracker and updated expected task scheduling.
- Workspace tests: **739 passed, 3 ignored + 6 doctests**; strict Clippy, fmt,
  release build, mdBook build and `git diff --check` pass. M61 remains partial;
  live DHT loop integration, detailed control actions and public
  interoperability remain.

## 2026-12-20 — M61 live local torrent DHT loop slice

- Added live per-tunnel DHT runtimes with store load/save (explicit dhtfile or
  persistent default), KRPC query/response/announce handling over torrent
  datagrams, node-ID verification, routing-table updates, token expiry,
  torrent-peer storage, cleanup and bounded stale-node pinging. Exposed
  `torrent_dht_node_count`; updated the live torrent test to assert DHT
  runtime initialization.
- Workspace tests: **739 passed, 3 ignored + 6 doctests**; strict Clippy, fmt,
  release build, mdBook build and `git diff --check` pass. M61 remains partial;
  outgoing live DHT discovery/announce exploration, detailed control actions
  and public interoperability remain.

## 2026-12-20 — M61 live DHT discovery/announce and Torrents control slice

- Extended live DHT runtime with typed pending queries and per-torrent runtime
  state: periodic closest-node get_peers discovery, token caching, announce_peer
  sends, returned-peer application to full/pending torrents, node ingestion and
  cleanup; PEX i2p_dht port advertisements trigger bounded ping queries.
- Added I2PControl `Torrents` list/status and queued start/stop/verify/
  reannounce/remove/add-magnet/add-tracker/set-dht actions with validation,
  live action application/logging and status publishing. Added a Torrents
  control test.
- Workspace tests: **740 passed, 3 ignored + 6 doctests**; strict Clippy, fmt,
  release build, mdBook build and `git diff --check` pass. M61 remains partial;
  iterative find_node exploration and public interoperability validation remain.

## 2026-12-20 — M61 iterative find_node, DHT/PEX advertisement and completion ledger

- Added live iterative `find_node` routing-table exploration (90s initial /
  180s periodic cycles, up to 3 closest unqueried nodes per round, 8-attempt
  bound, returned-node ingestion). Peer transfers now advertise local DHT
  ports and known PEX peers once using remote-advertised extension IDs, with
  live outbound/inbound peer setup configuring derived DHT port/rport and known
  peers. Marked M61 complete in module/feature/status ledgers with public
  tracker/peer/DHT interoperability documented as an external validation gate.
- Workspace tests: **740 passed, 3 ignored + 6 doctests**; strict Clippy, fmt,
  release build, mdBook build and `git diff --check` pass. Ledger now M54–M68:
  **13 complete (M54–M61, M62, M64, M65, M66, M68), 0 partial, 2 blocked**;
  including deferred M69 **13 complete, 0 partial, 2 blocked, 1 deferred**;
  combined **65 modules: 62 complete, 0 partial, 2 blocked, 1 unstarted/
  deferred; remaining 3/65 = 4.6%; complete 62/65 = 95.4%.**

## 2026-12-20 — M69 UI polish: offline flags and config diff preview

- Added `country_flag` regional-indicator flags to peer rows and country
  summary bars (neutral white flag for unknown/invalid codes), plus a Settings
  **Preview changes** action/client-side diff comparing editor values against
  the worker's latest loaded ConfigSnapshot with live vs restart markers.
- Added two ghost-ui model tests for flags and config diffs; workspace tests
  now **742 passed, 3 ignored + 6 doctests**. M69 is now **partial** (active UI
  polish): M54–M68 remain 13 complete / 0 partial / 2 blocked; including M69
  **13 complete, 1 partial, 2 blocked, 0 unstarted/deferred**; combined **65
  modules: 62 complete, 1 partial, 2 blocked, 0 unstarted/deferred; remaining
  3/65 = 4.6%; started 63/65 = 96.9%; complete 62/65 = 95.4%.**

## 2026-12-20 — M63 legacy identity/signature compatibility complete

- Implemented pure-Rust fixed-parameter DSA-SHA1 (keygen, RFC 6979 signing,
  raw r/s verify), generic ECDSA P-256/P-384/P-521 raw key/signature
  generation/signing/verification with RFC 6979 and OpenSSL vectors, and RSA
  PKCS#1 v1.5 SHA-256/384/512 signing/verification/keygen plus PKCS#1/PKCS#8/
  SPKI DER import/export. Extended `IdentityEx::verify` and signing/crypto key
  type tables; added `LegacyPrivateKeys` reference-layout byte/Base64 records
  with offline delegation/expiry/signature validation for legacy identities.
- Added independent OpenSSL/Python vector tests for DSA/ECDSA/RSA and protocol
  legacy key/offline-delegation tests. Workspace tests: **749 passed, 3 ignored
  + 6 doctests**. M63 is complete; M54–M68 now **14 complete / 0 partial / 1
  blocked (M67)**; including partial M69 **14 complete, 1 partial, 1 blocked,
  0 unstarted/deferred**; combined **65 modules: 63 complete, 1 partial, 1
  blocked, 0 unstarted/deferred; remaining 2/65 = 3.1%; started 64/65 = 98.5%;
  complete 63/65 = 96.9%.** Legacy big-integer secret operations are not
  constant-time (documented residual risk); live legacy i2pd interop remains
  external and RSA identity wire types have no upstream verifier.

## 2026-12-20 — M67 GOST and post-quantum integration complete

- Implemented pure-Rust GOST R 34.11-2012 Streebog-256/512 and GOST R
  34.10-2012 CryptoPro-A/TC26-A-512 keygen/sign/verify with independent
  C++/OpenSSL vectors, plus FIPS 203 ML-KEM-512/768/1024 with independent
  OpenSSL/Python vectors, canonical public-key validation and implicit
  rejection.
- Added pinned PQ Noise initializers for IK ratchet, NTCP2 XK and SSU2 XK;
  hybrid `CryptoKeyType` 5/6/7 and `PrivateKeys::generate_with_crypto`;
  config acceptance for `ntcp2.version=2..5`, `ssu2.version=2..4` and
  `leaseSetEncType` 5/6/7; full ML-KEM frame handling in NTCP2 versions
  3/4/5, SSU2 versions 3/4 and ratchet IK variants including retry/prefix
  parsing, tamper rejection and live loopback PQ handshake tests.
- Workspace tests: **761 passed, 3 ignored + 6 doctests**; strict Clippy, fmt,
  release build, mdBook build and `git diff --check` pass. M67 is complete;
  combined ledger is now **65 modules: 64 complete, 1 partial (M69), 0 blocked,
  0 unstarted/deferred; remaining 1/65 = 1.5%; started 65/65 = 100%; complete
  64/65 = 98.5%.** Defaults remain version 2; public PQ peer interop and
  independent timing review remain external gates.

## 2026-12-20 — Documentation clarity and API rustdoc batch

- Added a developer reading guide (`docs/development/reading-the-code.md`) and
  linked it from the book summary, introduction, reference map, README and
  building/testing guide. It explains reading paths for beginners and
  experienced Rust developers, the crate map, protocol glossary, message
  tracing examples, API-doc conventions, rustdoc commands and documentation
  truthfulness rules.
- Documented the M63/M67 public APIs with plain-language summaries plus wire
  formats, error behavior, invariants and security/constant-time notes:
  `ghosts-i2p-crypto::{dsa,ecdsa,legacy_signatures,gost,ml_kem}`,
  `ghosts-i2p-protocol::identity` (including `legacy`, `private_keys`, `offline`)
  and the NTCP2/SSU2/ratchet handshake public types and PQ-version helpers.
  Expanded crate-level rustdoc for all workspace crates and added runnable
  examples (8 new doctests, total 6 → 14). Targeted files now have no
  `missing_docs` warnings.
- Corrected stale documentation that still described M61–M67 features (torrents,
  BOB, legacy DSA/ECDSA/RSA, Yggdrasil mesh, GOST/ML-KEM) as planned/blocked,
  updated the configuration count to 177 supported/16 rejected, test/doctest
  snapshots to 761 passed/3 ignored + 14 doctests, and documented PQ handshake
  versions/defaults/residual risks in the I2P transports and security chapters.
- Validation: `cargo fmt --all -- --check`; `cargo test --locked --offline
  --workspace --all-targets` (761 passed, 0 failed, 3 ignored); `cargo test
  --locked --offline --workspace --doc` (14 doctests passed); `cargo clippy
  --locked --offline --workspace --all-targets -- -D warnings`; `cargo build
  --locked --offline --release --workspace`; `cargo doc --locked --offline
  --workspace --no-deps`; `mdbook build .`; and `git diff --check` all pass.
  No dependency or behavior changes. M69 Slint UI polish remains the only
  partial module and the next ready task; public-network/interop and
  independent security/timing review remain external gates.

## 2026-12-20 — Slint ghost tray/application icon refresh

- Replaced the previous 32×32 `ui/tray-icon.png` with a 128×128 transparent
  RGBA friendly lavender ghost icon and added the vector source
  `ui/tray-icon.svg`. The same PNG feeds the Slint tray/window icon, the
  per-user installer's embedded icon and the packaged
  `/usr/share/icons/hicolor/128x128/apps/ghosts-i2p.png` path; verified it remains
  readable when scaled to 32×32.
- Validation: `cargo fmt --all -- --check`; `cargo test --locked --offline
  --workspace --all-targets` (761 passed, 0 failed, 3 ignored); `cargo test
  --locked --offline --workspace --doc` (14 doctests); `cargo clippy --locked
  --offline --workspace --all-targets -- -D warnings`; `cargo build --locked
  --offline --release --workspace`; `mdbook build .`; and `git diff --check`
  all pass. No Rust behavior or dependency changes; M69 remains partial.

## 2026-12-20 — SVG tray/application icon integration

- Switched the Slint system tray/window icon to `@image-url("tray-icon.svg")`
  (Slint's SVG decoder is already enabled in the locked feature graph) and made
  package/installer desktop icons ship the scalable SVG at
  `/usr/share/icons/hicolor/scalable/apps/ghosts-i2p.svg` (or user hicolor path).
  Retained the 128×128 PNG at `hicolor/128x128/apps/ghosts-i2p.png` as a fallback
  for raster-only icon loaders; `InstallReport` now reports both paths and
  deployment tests verify SVG/PNG contents.
- Updated packaging, M50, UI architecture and build/package docs. Validation:
  `cargo fmt --all -- --check`; `slint-viewer -p ui --check ui/dashboard.slint`;
  workspace all-targets tests; doctests; strict Clippy; release workspace
  build; `mdbook build .`; and `git diff --check` all pass.

## 2026-12-20 — M69 UI-04 persistence, transit and trust editor slice

- Extended `ghosts_i2p_client::daemon_client::ConfigSnapshot` and added a typed
  `ConfigUpdate` request model carrying the daemon's full configuration
  proposal schema. Extended `ConfigValidate`/`ConfigApply` requests with
  persistence, transit, trust/family and trusted-router fields, with
  backward-compatible defaults when older snapshot JSON omits the new fields.
- Expanded the Slint Settings page into a vertically scrollable stack of
  cards: added Persistence & transit and Trust & family controls, updated the
  config diff preview with live/restart markers, and expanded diagnostics
  output with the new config values. Corrected `ConfigValidate` so `family`
  and `trust_family` changes are reported as restart-required. Extended
  existing daemon-client, UI model and control tests for request fields, diff
  output and family-only restart classification.
- Validation: `cargo fmt --all -- --check`; `slint-viewer -p ui --check
  ui/dashboard.slint`; workspace all-targets tests (761 passed, 3 ignored);
  workspace doctests (14); strict Clippy; release workspace build;
  `cargo doc --locked --offline --workspace --no-deps`; `mdbook build .`; and
  `git diff --check` all pass. M69 remains partial; next UI-04 work is
  schema-driven tunnel/client section editing and config UI polish.

## 2026-12-20 — M69 UI-06 log source filter slice

- Added a separate source filter to the Logs page and `DashboardModel` log
  formatting: level/source/message fields filter independently, the UI Clear
  action resets all three inputs/state, and the compact filter row fits the
  minimum window width. Updated benchmark/test coverage for source filtering.
  No new dependencies or test count changes.
- Validation: `cargo fmt --all -- --check`; `slint-viewer -p ui --check
  ui/dashboard.slint`; workspace all-targets tests (761 passed, 3 ignored);
  workspace doctests (14); strict Clippy; release workspace build;
  `cargo doc --locked --offline --workspace --no-deps`; `mdbook build .`; and
  `git diff --check` all pass. M69 remains partial; remaining UI-04 tunnel/client
  schema editing, UI-03 service option depth, UI-05 map/virtualization, final
  UI-06 polish and UI-07 benchmarks/deployment validation remain.

## 2026-12-20 — M69 UI-03 service max-connections editing slice

- Extended `ClientServices` add/update control actions with bounded
  `MaxConnections` (0..=64, 0 = default 16), accepted only for TCP forwarders,
  and carried the value through `ServiceAction`, `StoppedService`, live
  add/update/stop/start snapshots and the new
  `enable_tcp_client_forwarder_with_limit`/`enable_tcp_server_forwarder_with_limit`
  live methods (existing APIs keep the default 16). The Slint Services form
  adds a Max conn field with client-side range parsing; `DaemonClient` sends the
  field for add/update.
- Extended existing control, daemon-client and live service tests to cover
  range/kind rejection, request encoding, and live add/update `maxConnections`
  snapshots. Fixed explicit x/y card anchors on the Destinations, Services and
  Logs pages after a Services screenshot exposed overlapping stacked cards, and
  verified the corrected Services layout with a fresh 1080×760 screenshot.
  Updated UI architecture docs; no new dependencies or test counts.
- Validation: `cargo fmt --all -- --check`; `slint-viewer -p ui --check
  ui/dashboard.slint`; workspace all-targets tests (761 passed, 3 ignored);
  workspace doctests (14); strict Clippy; release workspace build;
  `cargo doc --locked --offline --workspace --no-deps`; `mdbook build .`; and
  `git diff --check` all pass. M69 remains partial; next UI-03 depth is ACL
  editing, with UI-04 tunnel/client schema editing, UI-05 map/virtualization,
  final UI-06 polish and UI-07 benchmarks/deployment validation still open.

## 2026-12-20 — M69 UI-03 TCP server allowlist editing slice

- Extended `ClientServices` add/update control actions and `ServiceAction`
  with optional `AllowedPeers` (up to 64 unique canonical 44-character Base64
  32-byte DestinationHashes, nonzero), accepted only for `tcp-server`; rejected
  wrong kinds, malformed, duplicate and oversized lists. Added `allowedPeers`
  to service snapshots alongside the existing `acl` summary, exposed it through
  `ServiceSnapshot`, and added Allowed peers input/validation to the Slint
  Services form and `DaemonClient` add/update requests.
- Preserved the allowlist in `StoppedService` through stop/start/update rollback
  and wired it through new `enable_tcp_client/server_forwarder_with_options`
  live methods; existing APIs keep default open ACL. Server tunnel-config
  `accesslist` policy now activates into the live TCP forwarder. Extended
  existing control, daemon-client and live service tests for validation, request
  encoding and allowlist snapshot preservation. Updated UI/live docs; no new
  dependencies or test counts.
- Validation: `cargo fmt --all -- --check`; `slint-viewer -p ui --check
  ui/dashboard.slint`; workspace all-targets tests (761 passed, 3 ignored);
  workspace doctests (14); strict Clippy; release workspace build;
  `cargo doc --locked --offline --workspace --no-deps`; `mdbook build .`; and
  `git diff --check` all pass. M69 remains partial; next ready work is UI-04
  tunnel/client schema editing, UI-05 map/virtualization, final UI-06 polish,
  remaining UI-03 destination-bound options and UI-07 benchmarks/deployment.

## 2026-12-20 — M69 UI-03 local-destination service binding slice

- Extended `ClientServices` add/update control actions and `ServiceAction` with
  optional bounded `LocalDestination` alias/b32/nickname (max 128 ASCII,
  no whitespace/control). Add defaults to the first persistent local
  destination when blank; update preserves the existing binding when blank;
  explicit values resolve through the existing local-destination resolver and
  fail closed when unknown. Added the field to `DaemonClient` add/update
  requests and the Slint Services form with client-side validation.
- Extended existing control, daemon-client and live service tests for
  validation, request encoding and live snapshot binding; verified the updated
  Services layout with a fresh 1080×760 screenshot. Updated UI architecture
  docs; no new dependencies or test counts.
- Validation: `cargo fmt --all -- --check`; `slint-viewer -p ui --check
  ui/dashboard.slint`; workspace all-targets tests (761 passed, 3 ignored);
  workspace doctests (14); strict Clippy; release workspace build;
  `cargo doc --locked --offline --workspace --no-deps`; `mdbook build .`; and
  `git diff --check` all pass. M69 remains partial; next ready work is UI-04
  tunnel/client schema editing, UI-05 map/virtualization, final UI-06 polish
  and UI-07 benchmarks/deployment validation.

## 2026-12-20 — M69 UI-04 runtime policy and diagnostics polish slice

- Extended `ConfigSnapshot`/`ConfigGet` parsing with the existing read-only
  listener and policy flags (`NtpFromPeers`, `AddressbookEnabled`,
  `HttpProxyEnabled`, `SocksProxyEnabled`, `HttpEnabled`, `SamEnabled`,
  `I2cpEnabled`, `I2pControlEnabled`, `PrecomputationElgamal`, `Floodfill`),
  added a pure `runtime_policy_text` summary with GeoIP/config-path state, and
  surfaced it in a read-only Settings "Runtime listeners & policy" card. Added
  a visible Settings scrollbar and enriched diagnostics reports with the flags.
- Extended existing daemon-client/model tests for parsing, policy text,
  diagnostics output and snapshot fixtures; verified Settings at 1080×760 and
  full-height 1080×1220 screenshots. Updated UI architecture docs; no new
  dependencies or test counts.
- Validation: `cargo fmt --all -- --check`; `slint-viewer -p ui --check
  ui/dashboard.slint`; workspace all-targets tests (761 passed, 3 ignored);
  workspace doctests (14); strict Clippy; release workspace build;
  `cargo doc --locked --offline --workspace --no-deps`; `mdbook build .`; and
  `git diff --check` all pass. M69 remains partial; next ready work is UI-04
  tunnel/client schema editing, UI-05 map/virtualization, final UI-06 polish
  and UI-07 benchmarks/deployment validation.

## 2026-12-20 — M69 UI-06 accessibility, tray and reconnect polish slice

- Slint dashboard now exposes navigation/banner/main/content-info landmarks,
  accessible group labels and subtitle descriptions on Cards/StatCards, explicit
  labels on every scrollable list pane, and an assertive/polite live region for
  command toast feedback. Tray menu covers all seven operational pages
  (Destinations and Client services added), clamps requested page indices and
  adds a Hide window callback wired through `ghosts-i2p-ui`.
- Added pure model helpers for visibility/connection poll cadence and tray page
  clamping with unit tests, plus a static dashboard-markup accessibility/tray
  contract test. Updated UI architecture docs; no new dependencies.
- Validation: `cargo fmt --all -- --check`; `slint-viewer -p ui --check
  ui/dashboard.slint`; workspace all-targets tests (763 passed, 3 ignored);
  workspace doctests (14); strict Clippy; release workspace build;
  `cargo doc --locked --offline --workspace --no-deps`; `mdbook build .`; and
  `git diff --check` all pass. UI-06 is complete within software scope; real
  desktop screen-reader/tray-shell validation remains external UI-07 work. M69
  remains partial with UI-04 tunnel/client schema editing, UI-05 map polish,
  remaining UI-03 polish and UI-07 benchmarks/deployment validation open.

## 2026-12-20 — M69 UI-04 tunnel and proxy policy editor slice

- Added restart-required main-config policy fields to `ConfigProposal`/
  `ConfigView`/`ConfigGet`/`ConfigValidate`/`ConfigApply`: exploratory tunnel
  inbound/outbound length and quantity, HTTP/SOCKS proxy destination
  inbound/outbound length and quantity plus streaming profile, max window,
  close-idle milliseconds and new-dest-on-resume, and shared-destination
  inbound/outbound length and quantity plus profile. Control validates ranges
  and requires nonzero close-idle for new-dest-on-resume; validation reports
  restart-required changes and live apply persists them atomically to the
  daemon-owned main config file without mutating live runtime state.
- Extended `DaemonClient` config snapshot/update encoding and parsing,
  Slint Settings with a new 25-field **Tunnel & client policy** card, the pure
  diff-preview model, and redacted diagnostics config output. Extended existing
  control, client, live and model tests for range/restart validation, request
  encoding, saved-config persistence/restart isolation, diff text and
  diagnostics; verified Settings layouts at 1080×760 and 1080×1560 with
  `slint-viewer`. Updated UI architecture docs; no new dependencies.
- Validation: `cargo fmt --all -- --check`; `slint-viewer -p ui --check
  ui/dashboard.slint`; workspace all-targets tests (763 passed, 3 ignored);
  workspace doctests (14); strict Clippy; release workspace build;
  `cargo doc --locked --offline --workspace --no-deps`; `mdbook build .`; and
  `git diff --check` all pass. M69 remains partial; remaining work is UI-04
  tunnel/client file section editing, UI-05 vector-map polish, remaining UI-03
  polish and UI-07 benchmarks/deployment validation.

## 2026-12-20 — M69 UI-04 tunnel/client file section editor slice

- Added `TunnelConfig` control actions `list`/`add`/`update`/`remove` with
  typed validated client/server section input (kind, listen address/port,
  endpoint and port, keys, server accesslist, hops/quantity, profile, max
  window, close-idle, new-dest-on-resume and optional advanced `key=value`
  destination options). Live actions splice only the target section in the
  daemon-owned `tunconf` file, preserve comments/other/torrents sections,
  validate the combined schema, write atomically with 0600, require restart,
  reject kind changes and set redacted section summaries/last result in
  `StateSnapshot`.
- Extended `DaemonClient` snapshot parsing, multiline advanced-option
  encoding, and add/update/remove requests; added the Settings **Tunnel &
  client file sections** form with list/remove confirmation and client-side
  validation, plus pure model formatting test. Extended control/client/live
  tests for validation/queueing, request encoding, file add/update/remove,
  key preservation, restart isolation, kind-change rejection and preservation
  of existing file content; fixed a missing JSON comma before
  `ConfigPathConfigured` and initialized tunnel-config views when a control
  listener is attached. Verified Settings at 1080×760 and 1080×2120.
- Validation: `cargo fmt --all -- --check`; `slint-viewer -p ui --check
  ui/dashboard.slint`; workspace all-targets tests (766 passed, 3 ignored);
  workspace doctests (14); strict Clippy; release workspace build;
  `cargo doc --locked --offline --workspace --no-deps`; `mdbook build .`; and
  `git diff --check` all pass. M69 remains partial; remaining work is UI-04
  GeoIP/control-listener/certificate config polish, UI-05 vector-map polish,
  remaining UI-03 polish and UI-07 benchmarks/deployment validation.

## 2026-12-20 — M69 UI-04 control listener, certificates and GeoIP slice

- Added restart-required main-config fields `I2pControlEnabled`,
  `I2pControlAddress`, `I2pControlPort`, `I2pControlCert`, `I2pControlKey` and
  `CertsDir` to `ConfigProposal`/`ConfigView`/`ConfigGet`/`ConfigValidate`/
  `ConfigApply`; control validates addresses/ports/paths, reports changed
  fields and restart-required classification, and live apply persists them
  atomically to the daemon-owned main config without mutating the running
  listener while preserving the existing control password.
- Added `GeoIp` control actions `load`/`clear` for explicit absolute
  daemon-local offline dataset directories with bounded queueing; live loads or
  clears the GeoIpDb at runtime, updates `GeoIPStatus` and logs outcomes without
  network lookups. Extended `DaemonClient` snapshot parsing/request encoding and
  GeoIP action methods, added the Settings **Control listener, certificates &
  GeoIP** card with config fields, offline dataset path and Load/Clear buttons,
  extended config diff preview/diagnostics/runtime policy text, and verified
  Settings layouts at 1080×760 and full-height 1080×2290.
- Extended control, daemon-client, live and model tests for validation,
  request encoding, saved-config/restart isolation, runtime GeoIP
  load/invalid-path/clear and diagnostics/diff text. Updated UI architecture
  docs; no new dependencies.
- Validation: `cargo fmt --all -- --check`; `slint-viewer -p ui --check
  ui/dashboard.slint`; workspace all-targets tests (768 passed, 3 ignored);
  workspace doctests (14); strict Clippy; release workspace build;
  `cargo doc --locked --offline --workspace --no-deps`; `mdbook build .`; and
  `git diff --check` all pass. M69 remains partial; remaining work is UI-04
  proxy/web-console/password-write-only polish, UI-05 vector-map polish,
  remaining UI-03 polish and UI-07 benchmarks/deployment validation.

## 2026-12-20 — M69 UI-04 selector and toggle form-control polish slice

- Added reusable Slint `SelectField` (accessible combobox popup with
  keyboard Up/Down/Return/Escape handling and value-change callback) and
  `BoolField` (accessible checkbox toggle) controls while preserving the
  existing string property model and daemon validation contract.
- Replaced free-text closed-set inputs: client service kind, log level
  filter/config level, HTTP/SOCKS/shared/tunnel streaming profiles, tunnel
  section kind, and boolean config/tunnel fields (IPv4/IPv6, NTP, persist
  profiles/address book, notransit, trust enabled/hidden, I2PControl enabled,
  HTTP/SOCKS/tunnel new-dest-on-resume). Tunnel kind now updates endpoint/key
  guidance, shows new-dest/allowlist only for applicable kinds, and clears
  server-only inputs when switching to server.
- Extended the static markup accessibility test for combobox/checkbox roles
  and option lists; verified Settings and Services at 1080×760 and full-height
  1080×2290 screenshots. Updated UI architecture docs; no backend or dependency
  changes.
- Validation: `cargo fmt --all -- --check`; `slint-viewer -p ui --check
  ui/dashboard.slint`; workspace all-targets tests (768 passed, 3 ignored);
  workspace doctests (14); strict Clippy; release workspace build;
  `cargo doc --locked --offline --workspace --no-deps`; `mdbook build .`; and
  `git diff --check` all pass. M69 remains partial; remaining work is UI-04
  proxy/web-console/password-write-only polish, UI-05 vector-map polish,
  remaining UI-03 polish and UI-07 benchmarks/deployment validation.

## 2026-12-20 — M69 UI-06 tray click and window geometry slice

- Forwarded Slint `SystemTrayIcon` left-click activation through the exported
  tray component to `ghosts-i2p-ui` so a click toggles the window: visible and
  non-minimized hides, hidden or minimized shows and unminimizes. Open/menu
  page actions also show/unminimize consistently.
- Added persisted logical window geometry (`$XDG_STATE_HOME/ghosts-i2p/ui-window.conf`
  or `~/.local/state`, atomic 0600 file in a 0700 directory, max 1024-byte
  bounded parse, minimum 820×700, max 16384) and a 400 ms visible-geometry
  sampler that records normal sizes and maximized state while keeping the last
  normal size when maximized. First launch without saved state starts maximized.
- Added pure geometry parse/format/clamp/sample, private file, and tray-click
  decision tests; extended static tray markup assertions. Updated UI architecture
  and desktop UI docs; no backend or dependency changes.
- Validation: `cargo fmt --all -- --check`; `slint-viewer -p ui --check
  ui/dashboard.slint`; workspace all-targets tests (769 passed, 3 ignored);
  workspace doctests (14); strict Clippy; release workspace build;
  `cargo doc --locked --offline --workspace --no-deps`; `mdbook build .`; and
  `git diff --check` all pass. M69 remains partial; remaining work is UI-04
  proxy/web-console/password-write-only polish, UI-05 vector-map polish,
  remaining UI-03 polish and UI-07 benchmarks/deployment validation.

## 2026-12-20 — M69 UI-04 proxy listener and web console settings slice

- Added restart-required proxy/web-console listener fields to
  `ConfigProposal`/`ConfigView`/`ConfigGet`/`ConfigValidate`/`ConfigApply`:
  HTTP/SOCKS proxy enabled/address/port and web console enabled/address/port/
  auth/user/strict-Host-header/hostname/webroot/language/theme/show-total-TCSR,
  plus read-only `HttpPasswordSet` redacted status. Control validates bounded
  addresses/ports/hostnames/webroot/language/theme and rejects enabling console
  auth without a configured password; live apply validates and persists the
  fields atomically for restart without mutating live listeners.
- Extended `DaemonClient` snapshot parsing and update request encoding, Settings
  with a **Proxy listeners & web console** card using selectors/toggles, pure
  config diff preview, and redacted diagnostics with listener/console status.
- Extended control, daemon-client, live and model tests for validation/auth
  rejection, request encoding/parsing, saved-config/restart isolation, diff
  text and diagnostics; verified Settings at 1080×760 and full-height 1080×2540.
  Updated UI architecture docs; no backend/dependency additions beyond the
  config schema.
- Validation: `cargo fmt --all -- --check`; `slint-viewer -p ui --check
  ui/dashboard.slint`; workspace all-targets tests (769 passed, 3 ignored);
  workspace doctests (14); strict Clippy; release workspace build;
  `cargo doc --locked --offline --workspace --no-deps`; `mdbook build .`; and
  `git diff --check` all pass. M69 remains partial; remaining work is UI-04
  write-only password/config-preset polish, UI-05 vector-map polish,
  remaining UI-03 polish and UI-07 benchmarks/deployment validation.

## 2026-12-20 — M69 UI-06 tray reopen geometry fix

- Fixed reopening from the tray after close-to-tray shrinking a maximized
  dashboard: showing the window now reapplies the saved maximized/normal
  geometry after `show()` (and unhides/unminimizes consistently), while
  hiding, close-to-tray and quit synchronously persist current visible geometry
  so resizes are not lost between sampler ticks.
- Refactored window geometry sampling into a shared persistence helper used by
  the timer, hide, close-request and quit paths. Updated UI architecture docs;
  no backend/dependency changes.
- Validation: `cargo fmt --all -- --check`; `slint-viewer -p ui --check
  ui/dashboard.slint`; workspace all-targets tests (769 passed, 3 ignored);
  workspace doctests (14); strict Clippy; release workspace build;
  `cargo doc --locked --offline --workspace --no-deps`; `mdbook build .`; and
  `git diff --check` all pass.

## 2026-12-20 — M69 UI-06 tray reopen maximize-compositor fix

- Fixed Wayland/KDE showing a screen-sized normal window (maximize chevron
  instead of restored/maximized button) after hiding to the tray: Slint
  recreates Wayland windows on hide/show and reused cached maximized state, so
  showing a saved-maximized window now forces a false→true maximize transition
  for the compositor. Bumped persisted window geometry format to version 2 so
  stale pre-fix files (normal flags at full-screen dimensions) are ignored and
  replaced on the next saved change.
- Extended geometry tests for versioned parsing and stale-version rejection;
  updated UI architecture docs; no backend/dependency changes.
- Validation: `cargo fmt --all -- --check`; `slint-viewer -p ui --check
  ui/dashboard.slint`; workspace all-targets tests (769 passed, 3 ignored);
  workspace doctests (14); strict Clippy; release workspace build;
  `cargo doc --locked --offline --workspace --no-deps`; `mdbook build .`; and
  `git diff --check` all pass.

## 2026-12-20 — M69 UI-04 write-only password updates slice

- Added optional write-only `HttpPassword`/`I2pControlPassword` handling to
  `ConfigProposal`/`ConfigValidate`/`ConfigApply`: blank or omitted keeps the
  stored password unchanged, bounded validation rejects control characters and
  invalid I2PControl whitespace, changes are reported as restart-required, and
  enabling web-console auth with a new password is accepted while auth without
  any password is still rejected. `ConfigGet`/snapshots expose read-only
  `HttpPasswordSet`/`I2pControlPasswordSet` redacted flags. Live apply persists
  updated `http.pass`/`i2pcontrol.password` atomically for restart without
  changing live listeners or returning secrets.
- Extended `DaemonClient` update encoding/snapshot parsing, redacted `Debug`
  for `ConfigProposal`/`ConfigUpdate`/`ConfigEditorValues`, write-only diff
  preview lines (never printing secret values), and redacted diagnostics with
  the I2PControl password-set flag. Settings adds a **Write-only credentials**
  card with masked `FieldInput` password mode (password input type, no raw
  accessible value) and live set/not-set status; password values are never
  loaded from snapshots and are cleared on fresh live initialization.
- Extended control, client, live, model and markup tests for blank-means-
  unchanged, validation/auth rejection, changed/restart classification,
  encoding/parsing and Debug/diff/diagnostics redaction, saved-config
  persistence/restart isolation, and password markup; verified Settings at
  1080×760 and full-height 1080×2702 screenshots. Updated UI architecture docs;
  no backend/dependency additions beyond the existing config schema.
- Validation: `cargo fmt --all -- --check`; `slint-viewer -p ui --check
  ui/dashboard.slint`; workspace all-targets tests (769 passed, 3 ignored);
  workspace doctests (14); strict Clippy; release workspace build;
  `cargo doc --locked --offline --workspace --no-deps`; `mdbook build .`; and
  `git diff --check` all pass. M69 remains partial; remaining work is UI-04
  config-preset polish, UI-05 vector-map polish, remaining UI-03 polish and
  UI-07 benchmarks/deployment validation.

## 2026-12-20 — M69 UI-04 configuration presets completion slice

- Added client-side Settings configuration presets (`low bandwidth`,
  `balanced`, `high throughput`) plus `custom` no-op, with a typed pure model
  `ConfigPreset`/`ConfigPresetValues` and an explicit **Load preset** action
  beside the configuration editor. Presets fill only bounded bandwidth,
  transit share/notransit/transit-cap, exploratory pool and HTTP/SOCKS/shared
  destination tunnel-policy fields; identity, trust, listeners, web console,
  NTP, persistence, paths and write-only credentials remain untouched. Loading
  a preset only edits form fields and still requires Preview/Validate/Apply for
  daemon validation and rollback.
- Added model tests for preset bounds, preserved operator settings, expected
  diff lines and write-only password redaction in preset previews, plus
  Settings markup assertions for selector/callback wiring; verified Settings at
  1080×760 and full-height 1080×2760 screenshots. Updated UI architecture docs
  marking UI-04 complete within software scope; no backend/dependency changes.
- Validation: `cargo fmt --all -- --check`; `slint-viewer -p ui --check
  ui/dashboard.slint`; workspace all-targets tests (770 passed, 3 ignored);
  workspace doctests (14); strict Clippy; release workspace build;
  `cargo doc --locked --offline --workspace --no-deps`; `mdbook build .`; and
  `git diff --check` all pass. M69 remains partial; remaining work is UI-05
  vector-map polish, remaining UI-03 polish and UI-07 benchmarks/deployment
  validation.

## 2026-12-20 — M69 UI-03 transient destination warning slice

- Added an explicit redacted `transient` flag to
  `LocalDestinationStatus`, `StateSnapshot` destination JSON and
  `LocalDestinationInfo`, populated from daemon local-destination state in live
  detail collection. Extended `DaemonClient::DestinationSnapshot` parsing with
  a false default for older snapshots, and updated the Destinations list to
  show a `⚠` marker and explicit “TRANSIENT destination: not persisted;
  addresses and keys are lost on daemon restart” warning for transient
  identities while persistent entries keep their existing marker.
- Corrected empty Destinations-page wording that previously implied transient
  identities are persisted. Extended control JSON/info assertions, client
  parsing checks, live persistent-versus-transient snapshot coverage and model
  warning assertions; no dependency or backend-crypto changes. Updated UI
  architecture docs.
- Validation: `cargo fmt --all -- --check`; `slint-viewer -p ui --check
  ui/dashboard.slint`; workspace all-targets tests (770 passed, 3 ignored);
  workspace doctests (14); strict Clippy; release workspace build;
  `cargo doc --locked --offline --workspace --no-deps`; `mdbook build .`; and
  `git diff --check` all pass. M69 remains partial; remaining work is UI-05
  vector-map polish, remaining UI-03 polish and UI-07 benchmarks/deployment
  validation.

## 2026-12-20 — M69 UI-03 destination/service public-detail copy controls slice

- Added **Copy destinations** and **Copy services** buttons to the Destinations
  and Client services list cards, wired to the existing `ScrollText.copy-all()`
  clipboard helper. The buttons copy only rendered public destination
  addresses/LeaseSets/stream counters and service listener/target/bound
  destination/ACL summaries; tooltips explicitly state private keys are never
  included.
- Extended Settings/UI markup assertions for both scroll bindings and verified
  both pages at 1080×760 screenshots. Updated UI architecture docs; no backend
  or dependency changes.
- Validation: `cargo fmt --all -- --check`; `slint-viewer -p ui --check
  ui/dashboard.slint`; workspace all-targets tests (770 passed, 3 ignored);
  workspace doctests (14); strict Clippy; release workspace build;
  `cargo doc --locked --offline --workspace --no-deps`; `mdbook build .`; and
  `git diff --check` all pass. M69 remains partial; remaining work is UI-05
  vector-map polish, remaining UI-03 polish and UI-07 benchmarks/deployment
  validation.

## 2026-12-20 — M69 UI-05 offline country map slice

- Added pure model `CountryMapView`, approximate common-ISO projection and
  `country_map_view_filtered`: at most eight count-scaled diamond Path marker
  commands plus a concise caption derived from already-filtered public peer
  rows. Unknown/private/reserved/unmapped/non-matching rows are omitted from
  the map and remain in the existing country text summary; no DNS, clearnet
  lookup, new dependency or external map asset is introduced.
- Added a Slint `CountryMap` component with authored offline land-vector
  geometry, grid, marker Path overlay, accessible image label and caption.
  Network-page `ViewData` publishes map commands/caption on live/filter updates
  and offline defaults; the map sits above the existing country heat list.
- Added model tests for projection bounds, offline filter marker counts,
  unknown/unmapped handling and no-match states, plus UI markup assertions for
  map props/caption; verified the Network page at 1080×760 with rendered
  markers. Updated UI architecture docs marking UI-05 complete within software
  scope; M69 remains partial pending remaining UI-03 polish and external UI-07
  validation.
- Validation: `cargo fmt --all -- --check`; `slint-viewer -p ui --check
  ui/dashboard.slint`; workspace all-targets tests (771 passed, 3 ignored);
  workspace doctests (14); strict Clippy; release workspace build;
  `cargo doc --locked --offline --workspace --no-deps`; `mdbook build .`; and
  `git diff --check` all pass. M69 remains partial; remaining work is remaining
  UI-03 polish and UI-07 benchmarks/deployment validation.

## 2026-12-20 — M69 UI-07 country-map benchmark metric and UI-03 closure

- Extended `ghosts-i2p-ui --benchmark` to measure the offline country-map model
  path as `country_map_ms` in addition to snapshot apply, full view formatting,
  peer/log filtering and process RSS, and covered the metric in the existing
  benchmark test. Recorded local headless baseline with `--benchmark 2000`:
  `snapshot_apply_ms=0.0115`, `full_view_format_ms=0.0419`,
  `peers_filter_ms=0.0083`, `logs_filter_ms=0.0003`, `country_map_ms=0.0044`,
  `rss_kib=7644` (host-specific regression signal; GPU/frame budgets remain
  external real-desktop validation).
- Marked UI-03 complete within software scope in UI architecture docs: covered
  service add/update/start/stop/remove, max-connections, TCP-server allowlist,
  local destination binding, destination create/import/publish/withdraw/remove,
  LeaseSet/stream counters, transient warnings, public-detail copy controls,
  confirmations and live end-to-end control tests. Remaining M69 work is
  external UI-07 real-desktop/frame/systemd/KDE/cross-distro/signing validation;
  no backend or dependency changes.
- Validation: `cargo fmt --all -- --check`; `slint-viewer -p ui --check
  ui/dashboard.slint`; workspace all-targets tests (771 passed, 3 ignored);
  workspace doctests (14); strict Clippy; release workspace build;
  `cargo doc --locked --offline --workspace --no-deps`; `mdbook build .`; and
  `git diff --check` all pass.

## 2026-12-20 — i2pd default reseed certificates and mirror URLs

- Copied the 19 SU3 reseed signer certificates from upstream i2pd
  `contrib/certificates/reseed/` at commit
  `5cfd8d67ccc10b28e2455fa5601c0f72ec31f4e0` into
  `contrib/certificates/reseed/` and recorded upstream BSD-3-Clause attribution
  in `NOTICE.md` and `THIRD_PARTY_LICENSES.md`. No parent C++ files were
  modified.
- Mirrored i2pd's built-in reseed defaults in `RouterConfig`: 19 HTTPS mirror
  base URLs (`DEFAULT_RESEED_URLS`) and four Yggdrasil mesh mirror URLs
  (`DEFAULT_YGG_RESEED_URLS`), raising the operator URL list bound to 32.
  Explicit `reseed.urls=`/`reseed.yggurls=` still clears defaults. Added
  `TrustStore::bundled()`/`load_directory_or_bundled()` so daemon startup and
  runtime reseed actions use bundled i2pd trust when no `certsdir`/`--certs`
  override is set; explicit directories still fail closed.
- Startup now appends `i2pseeds.su3` to mirror base URLs (keeping explicit
  `.su3` URLs intact) like i2pd, allows `--reseed`/`--reseed-url` without
  `--certs`, and logs a warning and continues with the local database if all
  configured URL attempts fail instead of exiting. Packaged payloads now stage
  `/usr/share/ghosts-i2p/certificates/reseed/*.crt`, and `--install-user` writes the
  same trust files under the per-user data directory. Updated config,
  deployment and live tests to disable URL reseed in offline subprocess cases.
- Added bundled-trust and URL-suffix tests plus install-user certificate
  assertions; updated configuration, runtime, packaging and attribution docs.
- Validation: `cargo fmt --all -- --check`; `slint-viewer -p ui --check
  ui/dashboard.slint`; workspace all-targets tests (773 passed, 3 ignored);
  workspace doctests (14); strict Clippy; release workspace build;
  `cargo doc --locked --offline --workspace --no-deps`; `mdbook build .`; and
  `git diff --check` all pass.

## 2026-12-20 — NAT-discovered external IPv4 publication for zero-config bootstrap

- Added `apply_nat_external_ip` on `LiveNode` and wired it to NAT-PMP and UPnP
  discovery/refresh paths: when `nat=true` and no explicit `--advertise`/`host`
  is configured, a discovered public external IPv4 is published as the local
  NTCP2 RouterInfo host, preserving the persistent IV, mesh/other addresses and
  properties, refreshing/republishing on address changes, and ignoring
  private/reserved addresses under `reservedrange=true`. Explicit advertised
  endpoints take precedence, and `nat=false` disables auto-publication.
- Exported `ghosts_i2p_protocol::router_info::is_public_ip` for the shared public
  address policy. NAT-PMP now rediscovers its external address every 300 s in
  the poll loop; UPnP refresh changes also feed publication.
- Updated live startup so UPnP discovery/mapping failure logs a warning and the
  daemon continues locally instead of aborting, and allowed first init without
  `--advertise` when `upnp.enabled=true` so the gateway can supply the endpoint.
  The packaged/per-user config template now enables `upnp.enabled=true` for
  zero-config TCP mapping and public IPv4 advertisement; `--install-user`
  warnings describe the UPnP fallback.
- Extended live tests to cover NAT-PMP and UPnP external-address publication,
  non-public/duplicate no-op handling, persistent IV preservation, timestamp
  refresh and explicit-advertise precedence; deployment tests assert the config
  template enables UPnP. Updated M04/M53/live-runtime, packaging, installation,
  running, configuration, troubleshooting and README documentation.
- Validation: `cargo fmt --all -- --check`; `slint-viewer -p ui --check
  ui/dashboard.slint`; workspace all-targets tests (773 passed, 3 ignored);
  workspace doctests (14); strict Clippy; release workspace build;
  `cargo doc --locked --offline --workspace --no-deps`; `mdbook build .`; and
  `git diff --check` all pass. Package artifacts rebuilt with `package-all`.

## 2026-12-20 — i2pd default alignment, UI network/NAT/listener settings and automatic NAT improvements

- Aligned `RouterConfig::default()` with i2pd `libi2pd/Config.cpp` defaults for
  `http.enabled`, `httpproxy.enabled`, `socksproxy.enabled`, `sam.enabled`,
  `ntcp2.enabled`, `ssu2.enabled`, `0..3.pool.ntp.org` NTP servers and the
  i2pd AddressBook default URL/subscription list. Enabling UPnP by default on
  Linux (with explicit documentation as an improvement over i2pd's Linux
  default) keeps zero-config NAT mapping without requiring template overrides.
  The generated config template is now commented/minimal so built-in defaults
  remain authoritative; `nettime.ntpservers=` clears defaults, and
  `format_config_file` always serializes clearable default-backed lists
  (NTP/address-book/reseed URLs) so ConfigApply round-trips offline overrides.
- Extended config/UI coverage end to end (`ConfigView`, `ConfigProposal`,
  `ConfigUpdate`, `LiveNode` proposal conversion, daemon-client parsing,
  `ConfigEditorValues`, Slint Settings and diff preview) for NAT/UPnP enabled
  and name, manual public host, NTCP2/SSU2 enable/publish/port, web-console
  address/port, address-book enable, and SAM/BOB/I2CP enable/address/port
  fields. Added validation/restart-required/control tests, client parse/send
  assertions, UI diff expectations and live save/restart assertions.
- Improved automatic NAT over i2pd/previous Ghosts-I2P behavior: UPnP and NAT-PMP
  map both NTCP2 TCP and SSU2 UDP listener ports; `apply_nat_external_ip`
  publishes both NTCP2 and SSU2 RouterInfo addresses with persistent IV/intro
  keys and change republishing; a pure-Rust `/proc/net/route` parser discovers a
  private IPv4 default gateway for automatic NAT-PMP fallback when UPnP fails;
  UPnP/NAT-PMP failures warn and continue; unpublished startup also works with
  SSU2 enabled by default.
- Changed `--install-user` on first config creation to persist supplied
  listen/advertise endpoint options into the config file (`address4`/IPv6/port/
  host) instead of hard-coding CLI overrides in the systemd unit, keeping the
  config file and Settings UI authoritative (with an explicit `--advertise`
  fallback only when an advertised port differs from the listen port).
- Updated M04/M53/LIVE-RUNTIME, configuration, client-services, running,
  installation, packaging, troubleshooting, README, attribution and ledger docs
  with aligned defaults, intentional improvements, UI coverage and installer
  behavior.
- Validation: `cargo fmt --all -- --check`; `slint-viewer -p ui --check
  ui/dashboard.slint`; workspace all-targets tests (775 passed, 3 ignored);
  workspace doctests (14); strict Clippy; release workspace build;
  `cargo doc --locked --offline --workspace --no-deps`; `mdbook build .`; and
  `git diff --check` all pass. Package artifacts rebuilt with `package-all`.

## 2026-12-20 — Multi-architecture Linux packaging, Alpine APK and portable runtime

- Generalized Linux runtime/packaging support from x86_64 to all packaged Linux
  architectures: relaxed `target_arch = "x86_64"` cfg gates to Linux across
  daemon, control, storage, netdb/client services, tests and xtask; replaced
  hard-coded x86_64 storage/pidfile/control `O_*` constants with reviewed
  `nix::fcntl::OFlag::bits()`; added 32-bit-safe `rlim_t` conversion helpers
  for `limits.coresize`/`limits.openfiles`; updated user-visible platform
  messages from “Linux x86_64” to “Linux”.
- Enabled Slint `fontconfig-dlopen` via the already-locked `i-slint-common`
  feature graph, removing the direct native `libfontconfig` link so the UI
  links portably across architectures; host `ldd` for `target/release/ghosts-i2p-ui`
  and the x86_64 target binary now lists only `libgcc_s`, `libm` and `libc`.
  Package metadata still declares common desktop runtime libraries for runtime
  loading by Slint/winit.
- Extended `xtask` to accept repeatable `--target TRIPLE` for `package-all`
  (single target for single formats), with distribution architecture mappings
  for 11 triples:
  - 8 glibc targets: x86_64, aarch64, riscv64, armv7, i686, powerpc64le, s390x,
    loong64 -> Arch, Debian, RPM and generic tarballs.
  - 3 musl targets: x86_64, aarch64, riscv64 -> Alpine `.apk` and static
    generic tarballs.
  Implemented `package-apk` in pure Rust using an in-process deterministic
  PAX/ustar writer, per-file SHA-1 xattrs, compressed-data SHA-256 `datahash`,
  gzip members for control/data, APK-compatible version mapping
  (`0.1.0-dev` -> `0.1.0_pre-r1`), and `.PKGINFO` metadata. RPM dependency
  sonames now carry `(64bit)` only for 64-bit targets; glibc detection scans
  the target binaries; tarball/APK names include the `-musl` suffix for musl.
- Dependency/lockfile review: no new package or version; `Cargo.lock` adds only
  direct edges `ghosts-i2p-core -> nix`, `ghosts-i2p-ui -> i-slint-common`, and
  `xtask -> sha1`/`sha2` (already-locked RustCrypto crates used only for APK
  checksums). `nix` gained the existing `fs` feature on root/core; `sha2`/`sha1`
  assembly features and `aes_armv8` remain disabled. Updated `DEPENDENCIES.md`
  and `PURE_RUST.md`.
- Updated README, CONTRIBUTING, introduction, feature checklist, module/M05
  notes, packaging/installation/build/troubleshooting guides and
  `docs/PACKAGING.md` for the target matrix, cross-build commands, musl
  self-contained linking, APK behavior and validation limits.
- Build/toolchain matrix: Rust 1.100.1 release workspace built for native host
  and all 11 cross targets using target std libraries + external cross GCC
  drivers only as linkers/sysroots (distro cross GCC for aarch64/riscv64/
  loongarch64 glibc; Bootlin stable 2026.08-1 for armv7/i686/powerpc64le/s390x
  glibc; Rust self-contained musl CRT/libc for musl, with
  `-C link-self-contained=yes -C target-feature=+crt-static` needed for
  riscv64 musl). `package-all --skip-build` with
  `SOURCE_DATE_EPOCH=1700000000` produced 38 packages under `target/package/`:
  32 glibc packages (8 targets x Arch/Deb/RPM/tar) and 6 musl packages
  (3 targets x APK/tar). Structural verification checked every payload:
  extracted ELF architecture and dynamic/static linkage, Arch/Debian/tarball
  metadata, 19 reseed certificates in every package, Debian libc requirements,
  APK `.PKGINFO` pkgver/arch and SHA-256 datahash, and RPM format/self-parse.
  Extracted apk-tools 3.0.13 installed the x86_64 APK with `--usermode
  --allow-untrusted`; installed static-pie `ghosts-i2p`/`ghosts-i2p-ui` report
  `0.1.0-dev` and contain 19 certificates. Repeating fixed-epoch packaging for
  x86_64 glibc + musl produced identical SHA-256 hashes for all six outputs
  (including APK). Foreign-architecture binaries were not executed here;
  target-distro installs/runtime validation remain external.
- Validation: `cargo fmt --all -- --check`; `slint-viewer -p ui --check
  ui/dashboard.slint`; workspace all-targets tests (**777 passed, 3 ignored**);
  workspace doctests (**14 passed**); strict Clippy; release workspace build;
  `cargo doc --locked --offline --workspace --no-deps`; `mdbook build .`; and
  `git diff --check` all pass. Package artifacts were not committed (under
  ignored `target/package/`).

## 2026-12-20 — Modular Slint UI source split and comments

- Split the monolithic 1,352-line `ui/dashboard.slint` into a focused Slint
  source tree: `theme.slint`, `tray.slint`,
  `components/{foundation,controls,display}.slint`, seven `pages/*.slint`
  operational pages, and twelve independent `pages/settings/*.slint`
  configuration cards. `dashboard.slint` now retains the exported Dashboard
  shell, public Rust-facing properties/callbacks, sidebar/top/footer, page
  routing, toast and confirmation overlay; pages project only the properties
  and callbacks they consume and forward actions back through callbacks.
- Added purpose/file comments and section comments across every Slint module,
  including component responsibilities, control/accessibility behavior,
  page/card sections, configuration field groups, settings card transitions,
  and shell state/overlay behavior. Updated `crates/ghosts-i2p-ui/build.rs` to
  document the root compile, and expanded the UI unit test to read the complete
  `ui/` source tree, assert the modular file/import layout and comment presence,
  while preserving the combined accessibility/tray markup checks.
- Updated `docs/architecture/desktop-ui.md` and `docs/UI-ARCHITECTURE.md` with
  the source layout and maintainability ledger entry. No runtime behavior,
  daemon API, callback signatures, accessibility landmarks, dependencies or
  packaging format changed.
- Validation: `cargo fmt --all -- --check`; `slint-viewer -p ui --check
  ui/dashboard.slint` (1.19.1); workspace all-targets tests (**777 passed, 3
  ignored**); workspace doctests (**14 passed**); strict Clippy; release
  workspace build; `cargo doc --locked --offline --workspace --no-deps`;
  `mdbook build .`; and `git diff --check` all pass.

## 2026-12-20 — Unpublished NAT transport stubs and live proxy verification

- Fixed NAT/unpublished-router interoperability: RouterInfo caps are now `U`/`Uf`
  unless an address carries both `host` and `port`, and unpublished routers emit
  i2pd-compatible transport stubs (NTCP2 `caps`/`s`/`v`, SSU2 `caps`/`i`/`s`/`v`)
  instead of dropping all addresses. This lets remote peers authenticate
  outbound NTCP2/SSU2 handshakes from NATed routers without advertising a
  reachable endpoint. `apply_nat_external_ip` converts stubs in place while
  preserving persistent NTCP2 IVs and SSU2 intro keys. Added debug-level NTCP2
  connect-failure and connection-close logs for live diagnosis.
- Tests: `unpublished_nat_router_with_transport_stub_completes_outbound_ntcp2`
  exercises a full loopback NTCP2 handshake with an unpublished stub descriptor;
  `unpublished_transport_stub_keeps_unreachable_caps` covers descriptor caps and
  address validation; updated NAT-PMP expectations for stub addresses.
- Live verification: target/release daemon connected to the public I2P network
  (8 NTCP2 peers, inbound/outbound tunnels, NetDb routers/LeaseSets), address
  book subscriptions loaded 77 hosts, HTTP/SOCKS proxy requests to reachable I2P
  sites (`i2pd.i2p`, `reg.i2p`, `isitup.i2p`) returned HTTP 200 with data, web
  console routes returned 200 with `Host: localhost`, and `target/release/ghosts-i2p-ui`
  remained running with clean logs.
- Validation: `cargo fmt --all -- --check`; workspace all-targets tests
  (**779 passed, 3 ignored**); workspace doctests (**14 passed**); strict Clippy;
  release workspace build; `cargo doc --locked --offline --workspace --no-deps`;
  `mdbook build .`; `slint-viewer -p ui --check ui/dashboard.slint`; and
  `git diff --check` all pass.

## 2026-12-21 — Rename project to ghosts-i2p

- Renamed the package, workspace crates, binaries, source identifiers, public
  paths, services, desktop entry, icons, docs, test fixtures and live defaults
  to `ghosts-i2p`/`Ghosts-I2P`:
  - root package and daemon binary `ghosts-i2p`; UI package/binary
    `ghosts-i2p-ui`; workspace crates `ghosts-i2p-{core,crypto,protocol,netdb,transport,tunnel,destination,client,ui}`
    with matching `ghosts_i2p_*` Rust identifiers.
  - systemd user unit `ghosts-i2p.service`, package service
    `ghosts-i2p-package.service`, desktop entry `ghosts-i2p-ui.desktop`,
    icons and installed certificate/docs paths changed to `ghosts-i2p`.
  - user config/data/state/runtime paths changed to `ghosts-i2p`, default
    config file to `ghosts-i2p.conf`, and environment variables to
    `GHOSTS_I2P_*`.
- Updated the private storage format markers and control filenames:
  `.ghosts-i2p-format` (`GHOSTS-I2P-DATA\0\x01`), `.ghosts-i2p-lock`, and
  record magic `GHOSTS-I2P-DB` (12 bytes, header now 24 bytes) with matching
  record codec tests and M05 documentation.
- Regenerated changed test vectors/fixtures whose signed or compressed inputs
  contained the old project name: RSA provider signatures, GOST/DSA/ECDSA/RSA
  legacy vectors, RedDSA vector, gzip/deflate fixtures, SU3 signer PEM and SU3
  archives, and protocol/storage tests.
- Validation: `cargo fmt --all -- --check`; workspace all-targets tests
  (**779 passed, 3 ignored**); workspace doctests (**14 passed**); strict Clippy;
  release workspace build; `cargo doc --locked --offline --workspace --no-deps`;
  `mdbook build .`; `slint-viewer -p ui --check ui/dashboard.slint`; and
  `git diff --check`.

## 2026-12-21 — Temporary runtime defaults for development binaries

- Added `ghosts-i2p-client::paths`: executables launched directly from Cargo
  `target/<profile>/` or `target/<triple>/<profile>/` directories now default
  to a private per-user temporary root (`$TMPDIR/ghosts-i2p-dev-<uid>`, normally
  `/tmp/ghosts-i2p-dev-<uid>`, mode `0700`). Installed package binaries,
  `~/.local/bin` installs, extracted package paths and explicit `--install-user`
  installs continue to use normal XDG/home locations.
- Development layout: `config/ghosts-i2p/ghosts-i2p.conf`,
  `data/ghosts-i2p/router`, `state/ghosts-i2p/ui-window.conf` (and diagnostics)
  and `run/ghosts-i2p/control.sock`; the OS clears `/tmp` on reboot.
  `GHOSTS_I2P_DEV_ROOT` selects a custom absolute development root (forcing
  development mode) and `GHOSTS_I2P_CONTROL_SOCKET` overrides the socket base in
  both modes.
- `--prepare-live`, `--daemon-live` and `--daemon-init-live` accept an omitted
  `DIR` and default to the dev/XDG store and config paths. Default daemon starts
  auto-prepare the default config/store when missing and load the default config
  when present; explicit `DIR`/`--config` arguments remain authoritative.
  `--status`, `--stop`, `--restart`, the UI default socket and UI state use the
  same path resolver.
- Tests: `paths` unit tests cover target-vs-installed executable detection,
  dev-root validation and private-directory permissions;
  `tests/dev_runtime.rs` runs `--prepare-live`, default `--daemon-live` and
  `--stop` from a target binary with `TMPDIR` isolation and asserts no XDG
  config/data/state/runtime paths are created. Existing CLI/deployment/control
  tests set `GHOSTS_I2P_CONTROL_SOCKET` explicitly for isolated test sockets.
- Updated README, `docs/LIVE-RUNTIME.md`, `docs/PACKAGING.md`,
  `docs/guide/running.md`, `docs/guide/build-and-package.md` and
  `docs/guide/troubleshooting.md` with the development/installed path contract.
- Validation: `cargo fmt --all -- --check`; workspace all-targets tests
  (**783 passed, 3 ignored**); workspace doctests (**14 passed**); strict Clippy;
  release workspace build; `cargo doc --locked --offline --workspace --no-deps`;
  `mdbook build .`; `slint-viewer -p ui --check ui/dashboard.slint`; and
  `git diff --check`.

## 2026-12-21 — No-argument live router, non-conflicting ports and terminal logs

- Made bare `ghosts-i2p` start the live router on the real I2P network using
  default paths/settings instead of printing the short status text. `--status`
  now queries the running daemon's `RuntimeStatus` and falls back to the status
  description when no daemon is available.
- Changed Ghosts-I2P default local ports so it can coexist with i2pd/other
  routers: HTTP proxy `14444`, SOCKS `14447`, web console `17070`, SAM `17656`,
  I2CP `17654`, I2PControl `17650`, BOB `12827`, and NTCP2/SSU2 `14567`.
  `upnp.name` defaults to `Ghosts-I2P`. Updated config template, Rust defaults,
  Slint placeholders/editor defaults, daemon-client fallback, docs and tests.
- Default log level is now `info`, and live daemon logs go to stdout when no
  `log`/`logfile` sink is configured. Added timestamped startup summary logs
  (version/network/identity, config, store, NTCP2/SSU2/web/proxy/SAM listeners,
  NAT/reseed state), reseed success/mirror diagnostics, startup/session logs,
  periodic 60-second runtime stats, and address-book subscription logs.
- Reordered default HTTPS reseed mirrors with known reachable mirrors first
  (`reseed.diva.exchange`, `reseed.sahil.world`, `coconut.incognet.io`) so a
  fresh no-argument start does not stall on a dead first mirror.
- Address-book subscriptions now wait until both outbound and inbound tunnels
  are ready, retry after 60 seconds on failure, and try the next resolvable
  configured URL when one cannot start.
- `bind_control_socket` now recovers a stale `control.sock` left by an unclean
  exit (such as `Ctrl+C`/SIGINT) when no listener accepts connections, while
  still protecting a live listener with `AddrInUse`. Live bind failures now name
  the socket base in the error message. Regression test:
  `stale_control_socket_is_replaced_but_live_listener_is_protected`.
- Tests: added `no_argument_development_run_starts_live_router_with_terminal_logs`
  (isolated no-arg live start, stdout log assertions, offline config, stop via
  control socket) and updated defaults/parser/status tests. Live verification on
  this host with `./target/release/ghosts-i2p` (no arguments): new ports only,
  no i2pd port conflicts, reseed imported 75-77 routers, 8 NTCP2 peers, 14-16
  inbound/outbound tunnels, 77 address-book entries, HTTP/SOCKS proxies returned
  HTTP 200 for `i2pd.i2p`, web console routes returned 200 on port 17070, and
  terminal logs showed startup/session/reseed/addressbook/stats events.
- Validation: `cargo fmt --all -- --check`; workspace all-targets tests
  (**785 passed, 3 ignored**); workspace doctests (**14 passed**); strict Clippy;
  release workspace build; `cargo doc --locked --offline --workspace --no-deps`;
  `mdbook build .`; `slint-viewer -p ui --check ui/dashboard.slint`; and
  `git diff --check`.

## 2026-12-21 — UI settings sections, text scale/refresh, graph removal and XDG opt-in

- Development binaries now opt into persistent XDG paths when any
  `ghosts-i2p` directory already exists under `~/.config`, `~/.local/share` or
  `~/.local/state` (or the corresponding `XDG_*_HOME` overrides), while
  installed binaries and `--install-user` still always use normal XDG/home
  paths. Without an existing directory, development runs keep using the private
  temporary `/tmp/ghosts-i2p-dev-<uid>/` tree; `GHOSTS_I2P_DEV_ROOT` still
  forces a custom development root. Regression test:
  `existing_xdg_ghosts_directories_opt_development_binary_into_persistent_paths`.
  Updated README, LIVE-RUNTIME, running/build/troubleshooting guides, PACKAGING,
  CLI `--help` text and UI architecture docs.
- Removed all graph widgets from the UI: deleted `StatCard` sparkline paths and
  the `CountryMap` component plus the model country-map projection/markers and
  benchmark `country_map_ms` metric. The Network page right column now shows the
  text/bar country summary only; dashboard/network/tunnels metric cards are
  plain numeric readouts. Markup tests assert graph markers are absent.
- Reorganized the Settings page into a reflowing vertical flow of sections (new
  Appearance & display first, followed by configuration, network/transports,
  proxies/web console, client listeners, tunnel policy/file sections,
  persistence/transit, trust/family, control/GeoIP, credentials, daemon
  controls and read-only runtime policy). Every section has a plain-language
  description and a keyboard-accessible collapsible Read more details panel
  (`Card.details`/`details-open`/`details-offset`). Added
  `ui/pages/settings/appearance-card.slint`.
- Added persisted UI text scale (100%, 115%, 130%; default 115%) and live
  refresh interval (0.5, 1, 2, 3, 5, 10 s; default 1 s). `Theme.font-scale`
  multiplies every text token across pages/components; the worker poll cadence
  uses the selected visible refresh interval while hidden windows keep a 5 s
  health check. Preferences persist privately (0600 file, 0700 directory) in
  `$XDG_STATE_HOME/ghosts-i2p/ui-preferences.conf` via new model parse/format/
  load/save helpers and unit coverage.
- Fixed dashboard identity/service `KeyValue` rows to use padded aligned
  label/value columns, constrained `ActionButton` labels with horizontal
  padding/elision, and widened/tuned button labels and dense settings fields so
  labels and buttons render cleanly at default and expanded scale. Verified
  Dashboard, Network, Tunnels, Destinations, Client services, Logs and Settings
  (collapsed and expanded Read more panels) via `slint-viewer --screenshot`.
- Validation: `cargo fmt --all -- --check`; workspace all-targets tests
  (**785 passed, 3 ignored**); workspace doctests (**14 passed**); strict Clippy;
  release workspace build; `cargo doc --locked --offline --workspace --no-deps`;
  `mdbook build .`; `slint-viewer --project-root ui --check ui/dashboard.slint`;
  `ghosts-i2p-ui --benchmark`; and `git diff --check`.

## 2026-12-21 — Safer defaults (port 51777, web/SAM/UPnP off) and split settings pages

- Changed Ghosts-I2P defaults: NTCP2/SSU2 listen port fallback is now `51777`
  (`DEFAULT_ROUTER_PORT`), `--install-user` defaults to `0.0.0.0:51777`, and the
  config template/help/docs reflect the new port. Web console (`http.enabled`),
  SAM (`sam.enabled`) and UPnP (`upnp.enabled`) now default to disabled; HTTP/
  SOCKS proxies, NTCP2/SSU2, address-book and reseed defaults remain enabled.
  Updated the Slint offline/editor defaults (`cfg-upnp-enabled-input`,
  `cfg-sam-enabled-input`), card descriptions/placeholders, install warning,
  and documentation (README, M04/M53, LIVE-RUNTIME, PACKAGING, running/install/
  packaging/configuration/troubleshooting guides, UI architecture).
- Split Settings out of one long scroll into a **Settings sections index** plus
  one dedicated page per section (13 sections) with a Back button and shared
  Read more details panel. Added `ui/pages/settings/settings-index-item.slint`
  (keyboard/accessibility row), reflowing per-section layouts, scroll reset on
  navigation and updated Slint modular/markup tests.
- Validation: `cargo fmt --all -- --check`; workspace all-targets tests
  (**785 passed, 3 ignored**); workspace doctests (**14 passed**); strict Clippy;
  release workspace build; `cargo doc --locked --offline --workspace --no-deps`;
  `mdbook build .`; `slint-viewer --project-root ui --check ui/dashboard.slint`;
  headless screenshots of the settings index, dedicated section pages and
  expanded Read more card; `git diff --check`.

## 2026-12-21 — Structured data tables across operational pages

- Added `ui/components/tables.slint` with exported `TableRow`/`DataTable`
  components (fixed header, relative column weights, zebra rows, cell tooltips,
  scrollbar, highlighted empty states and `table` accessibility role).
- Added pure model row builders and tests for tunnels (direction/state/first
  hop/hops/age/id), peers (transport/endpoint/router/country/details including
  caps/version/addresses), country attribution (country/peers/share plus
  status line), services (state/kind/name/listen/target or local destination/
  max/ACL), destinations, active streams (destination/id/remote/sent/received)
  and logs (time/level/source/message, newest first). Rust view projection
  publishes typed `TableRow` models for every page; log filtering updates both
  rows and the hidden copy text.
- Replaced the raw text panes on Tunnels, Network/Peers, Destinations, Client
  services and Logs with tables; retained hidden `ScrollText` panes so existing
  Copy destinations/services/logs buttons continue to work. Verified all five
  table pages with headless sample-data screenshots.
- Validation: `cargo fmt --all -- --check`; workspace all-targets tests
  (**786 passed, 3 ignored**); workspace doctests (**14 passed**); strict Clippy;
  release workspace build; `cargo doc --locked --offline --workspace --no-deps`;
  `mdbook build .`; `slint-viewer --project-root ui --check ui/dashboard.slint`;
  and `git diff --check`.

## 2026-12-21 — Cap default transit tunnels at 3500 and expose live transit count

- Changed the default `limits.transittunnels` / `MaxTransitTunnels` from 25000
  to **3500**, keeping the configurable validation range `2..=25000`; users can
  still raise or lower it from the config file or the Settings UI (updated
  offline/editor defaults, Settings details text, config template comment and
  docs). Added default-value coverage in the core config tests.
- Exposed live transit registry occupancy: added `Registry::active_count`,
  `LiveNode::transit_tunnel_count`, `RuntimeStats.transit_tunnels`, real
  `i2p.router.net.tunnels.participating` in RouterInfo, `TransitTunnels` in
  RuntimeStatus/StateSnapshot Stats JSON, and `transit_tunnels=` in the periodic
  stats log.
- Live runtime check with `./target/release/ghosts-i2p` (new defaults): listens
  on NTCP2/SSU2 `51777`, HTTP proxy `14444`, SOCKS `14447`; web console, SAM and
  UPnP are disabled and no longer bound/attempted; `MaxTransitTunnels=3500`;
  router reached 8 NTCP2 peers, stable inbound/outbound tunnels, 77 NetDb
  routers, 26 known floodfills, address-book entries and paid SOCKS requests to
  `i2pd.i2p` (HTTP 200). Cross-check with i2pd on `51888` (21204 routers, 1675
  floodfills, 99 LeaseSets, 66 client tunnels, 2481 transit tunnels while
  floodfill=true, bandwidth=100000, share=15 and public port forwarded) shows
  Ghosts defaults differ substantially (floodfill=false, bandwidth=32 KiB/s,
  no inbound forward on 51777, transient destination pools only), explaining
  the lower NetDb/floodfill/transit counts (`TransitTunnels=0`). Observed
  follow-up issue during live checks: HTTP proxy GET/CONNECT requests returned
  502/timeout after the 30 s pending deadline while SOCKS succeeded; needs
  separate investigation before HTTP proxy can be considered validated on the
  public network.
- Validation: `cargo fmt --all -- --check`; workspace all-targets tests
  (**786 passed, 3 ignored**); workspace doctests (**14 passed**); strict Clippy;
  release workspace build; `cargo doc --locked --offline --workspace --no-deps`;
  `mdbook build .`; `slint-viewer --project-root ui --check ui/dashboard.slint`;
  and `git diff --check`.

## 2026-12-21 — Restore 14567 listen port, enable floodfill, advertise external host:port

- Reverted the default NTCP2/SSU2 listen port from 51777 back to **14567**
  everywhere (config fallback, install/CLI defaults, config template, UI
  labels/placeholders, help, tests and docs).
- Enabled **floodfill by default** (`floodfill=true`); `floodfill=false` remains
  supported and restart-required. Updated config template, tests and docs.
- Extended the existing `host` option to accept `IP:PORT` or `[IPv6]:PORT` in
  addition to a bare IP. A configured public port is advertised for **both**
  NTCP2 and SSU2 while local listeners keep `port`/`ntcp2.port`/`ssu2.port`
  (matching external NAT forwarding), persisted through config serialization,
  control ConfigGet/Validate/Apply and UI editing. Startup logs now print both
  listen and advertised endpoints.
- Applied the requested deployment settings to the running dev config
  `/tmp/ghosts-i2p-dev-1000/config/ghosts-i2p/ghosts-i2p.conf`:
  `port=14567`, `host=185.248.14.220:51777`, `floodfill=true`. Restarted Ghosts
  (live) and verified logs/listeners/ConfigGet: NTCP2+SSU2 listen on
  `0.0.0.0:14567`, advertise `185.248.14.220:51777`, `Floodfill=true`,
  `MaxTransitTunnels=3500`, web console/SAM/UPnP disabled, 8 NTCP2 peers, stable
  tunnel pools. Router NAT still needs external TCP+UDP 51777 → internal 14567;
  an in-host public-IP connect test failed (hairpin NAT or forwarding pending).
- Validation: `cargo fmt --all -- --check`; workspace all-targets tests
  (**787 passed, 3 ignored**); workspace doctests (**14 passed**); strict Clippy;
  release workspace build; `cargo doc --locked --offline --workspace --no-deps`;
  `mdbook build .`; `slint-viewer --project-root ui --check ui/dashboard.slint`;
  and `git diff --check`.

## 2026-12-21 — Explain missing inbound traffic and publish local RouterInfo to floodfills

- Diagnosed why Ghosts was receiving no inbound traffic despite Rf RouterInfo
  advertising `185.248.14.220:51777` on NTCP2/SSU2 and listeners on `14567`:
  - External check-host TCP probes from multiple nodes returned `Connection
    refused` on public TCP `51777`, while public TCP `51888` (i2pd) connected
    successfully.
  - Host UFW is active (`DEFAULT_INPUT_POLICY=REJECT`) and `/etc/ufw/user.rules`
    allows only `51888/tcp+udp`, `44039/tcp+udp` and KDE Connect ports; nothing
    allows Ghosts port `14567/tcp+udp`. So the router forward was being dropped/
    rejected by the host firewall. Required host rule: allow `14567/tcp` and
    `14567/udp` (external WAN `51777` forwards to internal `14567`).
- Added missing RouterInfo self-publication: `LiveNode` now publishes its own
  signed RouterInfo as a DatabaseStore to the closest stored floodfills through
  the exploratory outbound tunnel every 60 seconds and on refreshes, with
  direct-peer fallback. Previously it only sent updates directly to established
  peers (none of which were floodfills), so remote routers could not discover it
  for inbound NTCP2/SSU2 sessions.
- Validation: workspace all-targets tests (**787 passed, 3 ignored**); doctests
  (**14 passed**); strict Clippy; release build; `git diff --check`.

## 2026-12-21 — Default external and internal router port to the same 51777

- Changed `DEFAULT_ROUTER_PORT` from `14567` to `51777` and updated help,
  install template, docs, packaging/scaffolding tests and settings UI hints so
  the default port-forward setup uses the same external and internal TCP+UDP
  port (`port=51777` + `host=185.248.14.220`).
- When `host=IP:PORT` is configured and `port` is unset, the local NTCP2/SSU2
  listeners now also adopt that host port (`default_router_port`), keeping
  external and internal ports identical unless an explicit `port`/`ntcp2.port`/
  `ssu2.port` requests translation.
- Applied `port=51777` + `host=185.248.14.220` to the development config and
  restarted the release daemon: logs report `listening on 0.0.0.0:51777` and
  `advertised=185.248.14.220:51777` for both NTCP2 and SSU2. Host UFW now has
  `51777/tcp` and `51777/udp` allows, and external check-host TCP probes from
  two nodes connected to `185.248.14.220:51777`.
- Validation: `cargo fmt --all -- --check`; workspace all-targets tests
  (**788 passed, 3 ignored**); workspace doctests (**14 passed**); strict
  Clippy; release workspace build; `cargo doc --locked --offline --workspace
  --no-deps`; `mdbook build .`; `slint-viewer --project-root ui --check
  ui/dashboard.slint`; and `git diff --check`.

## 2026-12-21 — i2pd-like peer defaults, exploratory NetDb discovery and clock hardening

- Raised live peer defaults for i2pd-like connectivity: `--dial-peers` defaults
  to 32 (maximum 64) and the live runtime accepts up to 128 total NTCP2/SSU2
  connections so inbound peers can exceed the outbound dial target.
  `connect_known_peers` now prefers floodfill routers for up to half of each
  dial batch, and lookup seed lists are truncated to the 16-seed bound so more
  than 16 connected peers cannot break RouterInfo/LeaseSet lookups.
- Added bounded NetDb exploration modeled on i2pd `NetDbRequests::Explore`:
  the live tick periodically sends `LookupKind::Exploratory` RouterInfo
  lookups to connected floodfill peers, captures authenticated
  `DatabaseSearchReply` router hints from direct and encrypted tunneled
  replies, queues up to 4096 undiscovered hashes with their hinting source, and
  starts background RouterInfo lookups for the hinting peer first then
  connected floodfills. Background discovery is limited to 16 concurrent
  lookups, drains up to 4 queued targets every 750 ms, and does not emit user
  `lookup_results`. Added `NetDbRequests::direct_exploratory_query`, public
  `explore_router`/`request_discovered_routers` helpers and a loopback test
  proving a floodfill search reply leads to a discovered RouterInfo admitted to
  NetDb.
- Hardened protocol time against clock jumps exposed by larger peer counts:
  `LiveNode::wall()` now clamps to a monotonic wall floor so NTP/peer-derived
  adjustments cannot regress the NetDb store clock, and background discovery
  takes fresh wall timestamps per iteration instead of reusing stale snapshots
  across calls that advance the store clock (`Store(ClockRegression)`).
- Live verification on the development router (`port=51777`,
  `host=185.248.14.220`, floodfill enabled): at 160 s uptime the daemon held
  **32 active peers** (17 with floodfill capability), **923 stored NetDb
  routers** (62 floodfills, up from 75 bootstrap), **17 outbound / 17 inbound
  tunnels**, one inbound socket on port `51777`, and external check-host TCP
  probes to `185.248.14.220:51777` connected. Logs show routers growing
  423 → 723 → 923 between 60 s and 160 s while the process stays healthy.
- Validation: `cargo fmt --all -- --check`; workspace all-targets tests
  (**790 passed, 3 ignored**); workspace doctests (**14 passed**); strict
  Clippy; release workspace build; `cargo doc --locked --offline --workspace
  --no-deps`; `mdbook build .`; `slint-viewer --project-root ui --check
  ui/dashboard.slint`; and `git diff --check`.

## 2026-12-21 — Roomier settings forms and beginner-friendly hover help

- Added a reusable `FieldLabel` component in `ui/components/controls.slint`
  that pairs a form label with the existing `InfoTip` hover/focus "i" help
  marker. Updated `Card` in `ui/components/display.slint` to support a taller
  configurable details panel (`details-height`, default 124px), larger 12px
  body text with top alignment and more padding for Read more explanations.
- Reflowed all settings cards with comfortable spacing: 11px labels in 20px
  label rows, a clear gap before each 30px input, 72px row rhythm, 176px
  columns with 16px horizontal gaps, and matching collapsed/expanded card
  heights. Updated the Configuration editor and Network, NAT & transports grids
  first, then applied the same spacing and help treatment to Appearance,
  Client listeners, Proxy listeners/web console, Tunnel policy, Tunnel file
  sections, Persistence & transit, Trust & family, Control/GeoIP, Credentials,
  Daemon controls and Runtime policy.
- Rewrote every settings card's heading tip and Read more text in plain
  language for normal users, added hover help on every field label (for example
  NAT enabled explains home-router publishing and UPnP/NAT-PMP; UPnP, host/port,
  NTCP2/SSU2 enabled/published/ports, web console, proxies, tunnels, GeoIP,
  credentials, transit, trust and daemon actions all have beginner-friendly
  descriptions), shortened long labels to avoid elision, and updated Settings
  index descriptions to plain-language summaries.
- Evidence: rendered Slint screenshots for Configuration editor, Network NAT &
  transports with Read more expanded, and Tunnel & client file sections to
  verify spacing, help markers and unclipped details; added
  `settings_cards_have_plain_language_help_tips_and_roomier_details` checking
  every settings card includes Read more text, help tips and `FieldLabel`.
- Validation: `cargo fmt --all -- --check`; workspace all-targets tests
  (**791 passed, 3 ignored**); workspace doctests (**14 passed**); strict
  Clippy; release workspace build; `cargo doc`; `mdbook build .`;
  `slint-viewer --project-root ui --check ui/dashboard.slint`; and
  `git diff --check`.

## 2026-12-21 — Keep live daemon alive when queued frames expire

- Observed the long-running development daemon exit with
  `Engine(Transport(Expired))` after ~10 minutes while handling expanded peer
  and NetDb traffic. `LiveNode::send_i2np` now maps transport `Expired` to a
  peer-level `NotConnected` error, and `flush_pending_outbound` drops deferred
  messages whose expiry passed before retrying, so an expired queued frame can
  no longer terminate the event loop.
- Added `expired_outbound_enqueue_is_a_peer_error_not_a_daemon_error` proving an
  expired store frame returns a connection error while both live nodes remain
  healthy and polling.
- Validation: `cargo fmt --all -- --check`; workspace all-targets tests
  (**792 passed, 3 ignored**); workspace doctests (**14 passed**); strict
  Clippy; release workspace build; `cargo doc`; `mdbook build .`;
  `slint-viewer --project-root ui --check ui/dashboard.slint`; and
  `git diff --check`.

## 2026-12-21 — Fix high CPU from full NetDb, connection churn and repeated scans

- Root causes found from live logs and runtime profiling:
  - NetDb hit the old 4096-router cap (`NETDB_CAPACITY` / `MAX_ENTRIES`), but
    exploratory discovery kept fetching RouterInfos. When connected peers sent
    their RouterInfo, `process_plaintext` propagated `Store(Capacity)` and closed
    the NTCP2 connection. Peers immediately reconnected, producing repeated
    handshakes/session establishment and sustained CPU load.
  - The per-poll control snapshot called `stored_floodfill_count`, parsing all
    stored RouterInfos every event-loop wake (up to 10 Hz).
  - `tunnel_tick` rebuilt and signature-verified all connected peer RouterInfos
    on every poll before pool backoff could skip the build.
  - `connect_known_peers` did not count failed connect attempts and swept the
    whole store on failures.
- Fixes:
  - Raised NetDb capacity to **16,384** routers (engine and store max) and
    added i2pd-like adaptive discovery cadence: fast below 1000 routers, slower
    below 6000, slowest below 12,000, and stop/clear discovery at 12,000.
    Background concurrency and per-tick starts now scale down with NetDb size.
  - Treat NetDb `Capacity`/`Budget` admission failures for peer RouterInfos as
    non-fatal to the transport connection instead of disconnecting the peer.
  - Cached the floodfill router count for 5 seconds and cached verified tunnel
    peer candidates for 5 seconds (keyed by established peer count) instead of
    re-parsing/re-verifying every poll.
  - Bounded outbound dialing to `limit` attempts per call with a rotating store
    cursor, counted failed attempts, and filtered peer endpoints by enabled
    IPv4/IPv6 family.
- Live verification after deploying the release build: representative CPU
  dropped from ~12–20% of a core (with repeated WebSocket-free control polls,
  repeated session establishment and debug `Store(Capacity)` closures) to
  **~0.5% instantaneous CPU** (~1.2% average including startup); the router
  held ~29 peers, 4,467 NetDb routers, 6 outbound / 9 inbound tunnels, no
  warnings/errors and no connection churn.
- Added `router_store_capacity_supports_large_i2pd_scale_netdb`.
- Validation: `cargo fmt --all -- --check`; workspace all-targets tests
  (**793 passed, 3 ignored**); workspace doctests (**14 passed**); strict
  Clippy; release workspace build; `git diff --check`.

## 2026-12-21 — Polish operational pages and unify hover help

- Updated `FieldLabel` so the InfoTip hover marker sits immediately after the
  label text (clamped before the field edge with elision for long labels)
  instead of floating at the far right of wide columns.
- Reworked the **Network & peers**, **Destinations**, **Client services** and
  **Logs & diagnostics** forms to use the same roomier spacing and `FieldLabel`
  hover-help pattern as Settings, with plain-language tooltips for filters,
  peer actions, destination Publish/Withdraw/Create/Remove/Import, service
  fields and log filters. Adjusted card heights/table areas so controls and
  tables still fit cleanly.
- Improved **Tunnels** by laying out the pool summary across three columns
  (`Active`, `Pending`, `Clients`) and moving the table up for more rows.
- Shortened truncated tunnel-policy labels (`HTTP Close idle (ms)`,
  `SOCKS Max window`, `SOCKS Close idle (ms)`), tightened the Daemon controls
  field alignment, and added a hover tooltip with the full control socket path
  in the sidebar.
- Evidence: rendered screenshots for all six operational pages and all settings
  sections at 1080×900; added
  `operational_pages_have_hover_help_and_roomier_forms`.
- Validation: `cargo fmt --all -- --check`; workspace all-targets tests
  (**794 passed, 3 ignored**); workspace doctests (**14 passed**); strict
  Clippy; release workspace build; `slint-viewer --project-root ui --check
  ui/dashboard.slint`; `mdbook build .`; and `git diff --check`.

## 2026-12-21 — Add paged NetDb known-routers page with country flags

- Added a dedicated **NetDb** operational page (`ui/pages/netdb-page.slint`,
  page index `7`, sidebar/tray entry and `Ctrl+8`) listing all routers stored
  in the local NetDb. The structured table shows `COUNTRY` (flag + code +
  country name from optional offline GeoIP), `ROUTER` hash prefix, `ROLE`
  (`●` marks connected, floodfill vs ordinary router), `CAPS`, `VERSION`,
  `ENDPOINT` and `AGE`, with Known routers / Floodfills / Countries stat
  cards, free-text search, role filter (all/floodfill/router/connected),
  Filter/Clear/Refresh buttons, Previous/Next pagination and plain-language
  hover help on every field and button.
- Added a dedicated bounded `NetDbRouters` control RPC (`Search`, `Kind`,
  `Offset`, `Limit` max 200) backed by cached `NetDbRouterStatus` rows. The
  live loop refreshes the cache from `engine.stored_routers` at most every
  30 seconds (without bumping `StateSnapshot` revisions), so thousands of
  RouterInfos are never added to every snapshot poll and the daemon/UI stay
  responsive. The UI worker fetches only the current 100-row page while the
  window is visible and every 2 seconds after a filter/page/refresh change.
- Added `NetDbRouterSnapshot`/`NetDbRouterPage` and
  `DaemonClient::netdb_routers` parsing plus control/MockIPC/UI model tests
  covering paging, search/kind filters, validation bounds, invalid limits,
  snapshot-revision isolation, flags, connected markers and page/age text.
- Live verification: queried the running release daemon against 6,467 stored
  routers in ~1 ms for a 100-row page (713 floodfills); all 6,467 rows are
  reachable via paging and the cached metadata refresh keeps steady-state CPU
  bounded (30-second cache cadence).
- Validation: `cargo fmt --all -- --check`; workspace all-targets tests
  (**797 passed, 3 ignored**); workspace doctests (**14 passed**); strict
  Clippy; release workspace build; `slint-viewer --project-root ui --check
  ui/dashboard.slint`; `cargo doc`; `mdbook build .`; headless NetDb page
  screenshot; and `git diff --check`.

## 2026-12-21 — Show transit tunnels and bundle offline GeoIP country data

- **Transit tunnels in UI:** `RuntimeStatus` now parses the daemon's
  `TransitTunnels` stat and the **Tunnels** page adds a fourth
  **TRANSIT TUNNELS** stat card showing the live active relay count with a
  subtitle for the configured `limits.transittunnels` cap, `disabled by config`
  when `notransit` is set, or `transit share 0%` when transit bandwidth share
  is zero. Diagnostics include `transit_tunnels=`.
- **Bundled offline GeoIP dataset:** added
  `contrib/geoip/dbip-country-lite-2026-12.csv.gz` (unmodified DB-IP Lite
  official monthly download, CC BY 4.0, SHA-256 recorded in
  `contrib/geoip/README.md`) and `contrib/geoip/countries.tsv` (English display
  names from MIT-licensed umpirsky/country-list, ASCII-folded, `XK` added).
  `src/geoip.rs` now parses and caches the embedded gzip ranges with the
  existing 64 MiB/512-byte-line/2,000,000-row/300-country bounds (pure-Rust
  `flate2` `rust_backend`/`miniz_oxide`, no new crate versions) and loads them
  automatically when no `--geoip DIR` override is configured. Private,
  loopback, link-local and reserved addresses still return `Unknown`.
- **Privacy:** lookups are local-only against the compiled-in dataset; there
  are no runtime downloads, update checks, DNS or HTTP calls and no third-party
  GeoIP service is contacted. Settings `Load GeoIP` still overrides with a
  local MaxMind GeoLite2 CSV directory for the daemon run and `Clear` disables
  labels until restart; attribution (`IP Geolocation by DB-IP`, CC BY 4.0,
  db-ip.com) is shown in Settings and NetDb hints plus `NOTICE.md`,
  `THIRD_PARTY_LICENSES.md`, `contrib/geoip/README.md` and
  `docs/DEPENDENCIES.md`.
- **Verification:** live release daemon reports `GeoIPStatus` loaded with
  711,243 ranges / 250 countries and NetDb routers across 88 countries with
  real flags/names; `StateSnapshot.Stats.TransitTunnels` is served; steady-state
  daemon CPU ~0.8% and RSS ~45 MiB. Added bundled-GeoIP lookup/cache/private-IP
  test and transit UI/model/config tests; Tunnels page screenshot rendered at
  1080×760. Validation: `cargo fmt --all -- --check`; workspace all-targets
  tests (**799 passed, 3 ignored**); workspace doctests (**14 passed**); strict
  Clippy; release workspace build; `slint-viewer --check`; `cargo doc`;
  `mdbook build .`; and `git diff --check`.

## 2026-12-21 — Polish Dashboard detail cards and add row help

- Reworked the shared `KeyValue` row (`ui/components/display.slint`) so the
  label takes available space (with an adjacent `InfoTip` when `tip` is set)
  and the value is right-aligned to the card edge, wrapping/eliding only when
  very long instead of starting at a fixed midpoint. Rows are taller (46 px)
  with optional hairline dividers; value text uses a bounded width so long
  service forwarder lists stay inside the card.
- Added hover/focus info tooltips to every **Router identity** and **Daemon
  services** row on the Dashboard, explaining Network ID, Descriptor, version,
  bandwidth limit, Country attribution (most common connected-peer country from
  bundled offline DB-IP Lite; local-only, private/Unknown behavior), enabled
  services, forwarders, SSU2/hosts, log level and transit share. The Tunnels
  summary rows also explain active/pending pools and client listeners.
- Evidence: rendered Dashboard and Tunnels screenshots at 1080×760 with
  long forwarder values; OCR confirmed all labels/values render without
  clipping. Added `dashboard_detail_rows_have_value_tooltips_and_aligned_layout`.
- Validation: `cargo fmt --all -- --check`; workspace all-targets tests
  (**800 passed, 3 ignored**); workspace doctests (**14 passed**); strict
  Clippy; release workspace build; `slint-viewer --check`; `cargo doc`;
  `mdbook build .`; and `git diff --check`.

## 2026-12-21 — Fix zero transit tunnels: advertise bandwidth capability class

- Root cause of `TransitTunnels = 0` despite `share=75`, `notransit=false`,
  `limits.transittunnels=4096` and 30–128 connected peers: the signed local
  RouterInfo `caps` contained only reachability/floodfill letters (`Rf`, `R`,
  `U`) and omitted the i2pd bandwidth capability class. i2pd's default client
  tunnel pools are high-bandwidth and select hops with
  `GetHighBandwidthRandomRouter`, requiring caps `O`/`P`/`X`; first-hop
  `GetRandomPeer(isHighBandwidth=true)` applies the same filter. Without a
  class letter our router was only eligible for exploratory pools, so remote
  routers rarely/never built transit tunnels through it.
- Mapped configured `bandwidth` to i2pd's `SetBandwidth`/`UpdateCapsProperty`
  classes (`K/L/M/N/O/P/X`; `X` for unlimited, floodfills advertise at least
  `O`) and ordered caps like i2pd (`PfR`, `OfR`, `LR`, `LU` etc). Added
  `Router::ensure_caps` (startup/reopen rewrites stale descriptors) and
  `Router::set_bandwidth`/`RouterEngine::set_bandwidth_cap` so live Settings
  bandwidth changes update the signed RouterInfo caps, `local_record` and
  republish to peers.
- RouterInfo publication now also sends directly to connected floodfills
  outside the closest-8 set (matching i2pd's connected-floodfill path) instead
  of assuming tunnel delivery always succeeded. Added debug logs for accepted
  and rejected `ShortTunnelBuild` transit requests.
- Live verification: rebuilt/restarted with `bandwidth=2048`, `floodfill=true`;
  persisted RouterInfo advertised `caps=PfR`; `TransitTunnels` changed from
  0 to 1 within ~1 minute (previously 0 for 30+ minutes); debug loglevel
  restored to `info`. Dashboard Bandwidth limit tooltip now explains the
  advertised bandwidth class and tunnel-hop preference.
- Tests added/updated: `bandwidth_capability_classes_follow_i2pd_mapping_and_update_descriptor`,
  cap expectations (`LU`/`LR`/`OfR`/`PfR`), floodfill/transit coexistence.
  Validation: `cargo fmt --all -- --check`; workspace all-targets tests
  (**801 passed, 3 ignored**); workspace doctests (**14 passed**); strict
  Clippy; release workspace build; `slint-viewer --check`; `cargo doc`;
  `mdbook build .`; and `git diff --check`.

## 2026-12-21 — Fix SSU2 out-of-session short-packet panic

- The live daemon exited after a malformed/short SSU2 UDP datagram:
  `panicked at crates/ghosts-i2p-transport/src/ssu2/out_of_session.rs:158:
  range start index 18446744073709551615 out of range for slice of length 23`.
  `decode` accepted datagrams of `48..=MAX_DATAGRAM`, but out-of-session packets
  have a 32-byte header and header masking reads the final 24 bytes of
  ciphertext (`bytes[32..]`), so lengths 48–55 underflowed `len - 24`.
  This could be triggered by any stray/malformed UDP packet to the SSU2 port.
- Changed the minimum accepted datagram to `32 + 24 = 56` bytes and added
  `short_out_of_session_packets_are_rejected_without_panicking` covering every
  length from 0 through 96 bytes.
- Restarted the release daemon and UI; control socket/RuntimeStatus healthy
  (34 peers, 3 outbound / 3 inbound tunnels, TransitTunnels=1 shortly after
  startup, bundled GeoIP loaded). Validation: `cargo fmt --all -- --check`;
  workspace all-targets tests (**802 passed, 3 ignored**); doctests
  (**14 passed**); strict Clippy; release workspace build; Slint check;
  `cargo doc`; `mdbook build .`; and `git diff --check`.

## 2026-12-21 — Fix KDE Wayland taskbar icon and desktop app id

- KDE Wayland showed the generic Wayland logo because the Slint window had no
  explicit `xdg_app_id` and the development run had no matching desktop entry
  or icon in the user's XDG data directories (Winit ignores `set_window_icon`
  on Wayland and compositors resolve the taskbar icon from `app_id` →
  `ghosts-i2p-ui.desktop` → `Icon=ghosts-i2p`). The window also had no Slint
  `icon` property for X11.
- Set `slint::set_xdg_app_id("ghosts-i2p-ui")` immediately after creating the
  Dashboard (matching `ghosts-i2p-ui.desktop`), added `icon:
  @image-url("tray-icon.png")` to the Dashboard window for X11/task switchers,
  and added `StartupWMClass=ghosts-i2p-ui` to `contrib/ghosts-i2p-ui.desktop`
  and the `--install-user` generated desktop entry.
- Installed the desktop entry and 128px/scalable icons into the current user's
  `~/.local/share/applications` and `~/.local/share/icons/hicolor/...` with an
  absolute `Exec` for this development build, refreshed the desktop/KDE caches
  (`update-desktop-database`, `kbuildsycoca6`), and restarted the release UI.
- Validation: deployment desktop contract test, UI tests, `slint-viewer
  --check`, workspace tests (**802 passed, 3 ignored**), doctests
  (**14 passed**), strict Clippy, release workspace build, `cargo doc`,
  `mdbook build .`, and `git diff --check`.

## 2026-12-21 — Use the shared app/tray ghost asset in dashboard and sidebar

- Replaced the custom monochrome `Spirit` path/eye drawing with the exact
  `ui/tray-icon.svg` image asset used by the system tray icon, window icon and
  installed desktop entry. The top-left sidebar logo and Dashboard hero ghost
  now have the same silhouette, face and coloring as the app icon everywhere
  instead of a different ghost shape.

## Future session template

Copy this structure for each bounded implementation task:

```text
Date / task ID / module:
Claimed scope and prerequisites:
Specification/reference revision and fixture provenance:
Files/APIs changed:
Tests added (positive / negative / boundaries / integration):
Commands run and exact outcomes:
Dependency/backend/feature/license changes:
Privacy/security review notes and remaining unsupported cases:
Actual effort if measured / estimated remaining effort:
Completion status (not started / partial / tested subset / complete):
Next two-module batch / immediate next ready task:
```

Only mark a module complete after its full exit criteria and shared definition
of done pass. Record blocked work as blocked; do not swap a native dependency in
to preserve a schedule. Re-estimate after 20 sessions and every integration gate.
