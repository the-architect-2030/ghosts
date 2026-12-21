# Dependency adoption record

This is the `PURE_RUST.md` "required adoption record" for the first external
crates the workspace adopts. It covers the M07 (runtime I/O reactor) OS selector,
the M09 (symmetric crypto and Noise transcript) and M10 (modern key agreement /
Ed25519) building blocks, and the OS entropy adapter.

Scope of this record: **the OS I/O selector, cryptographic primitives, OS
entropy and the reviewed pure-Rust TLS/X.509 provider chain recorded in the
2026-12-17 section below.** No async runtime or HTTP-client provider is
approved here. The M13 mapping-only exception and legacy arithmetic/TLS
adoptions are recorded below. Other legacy/curve work remains unapproved
(see "Known provider gaps" below).

## Decision

The anchors are RustCrypto, dalek and the `mio` project, which are reviewed Rust
implementations the policy prefers over handwritten crypto or custom syscall
shims. Several earlier modules (M01/M02/M05/M06/M08) deliberately stayed
dependency-free; that remains true for byte parsing, text
encodings, storage and DEFLATE/HTTP/ZIP. Cryptography and OS readiness are
different: the policy says to
prefer reviewed implementations and never to invent low-level cryptosystems, so
this is the first place a dependency is justified.

Selected direct dependencies (exact versions resolved in `Cargo.lock`):

| Crate | Version | License | Reason | Selected features |
| --- | --- | --- | --- | --- |
| `mio` | 1.2.4 | MIT | OS readiness selector for the M07 reactor | `default-features=false`, `net`, `os-poll` |
| `sha1` | 0.10.7 | MIT OR Apache-2.0 | protocol-mandated legacy SHA-1 only | default (`std`) |
| `sha2` | 0.10.9 | MIT OR Apache-2.0 | SHA-256/512 (I2P primary hash, Noise) | default (`std`) |
| `hmac` | 0.12.1 | MIT OR Apache-2.0 | HMAC-SHA-256 | default |
| `hkdf` | 0.12.4 | MIT OR Apache-2.0 | HKDF-SHA-256 (Noise `MixKey`, key derivation) | default |
| `siphasher` | 1.0.4 | MIT OR Apache-2.0 | SipHash-2-4 64-bit and 128-bit | default |
| `aes` | 0.8.4 | MIT OR Apache-2.0 | AES-256 block cipher | default |
| `cbc` | 0.1.2 | MIT OR Apache-2.0 | AES-CBC mode | default |
| `ecb` | 0.1.2 | MIT | AES-ECB mode (IV encryption) | default |
| `chacha20` | 0.9.1 | MIT OR Apache-2.0 | ChaCha20 stream (SSU2/LeaseSet) | default |
| `chacha20poly1305` | 0.10.1 | Apache-2.0 OR MIT | ChaCha20-Poly1305 AEAD (Noise) | `default-features=false`, `alloc` |
| `subtle` | 2.6.1 | BSD-3-Clause | constant-time tag comparison | default |
| `zeroize` | 1.9.1 | Apache-2.0 OR MIT | secret wiping | default |
| `getrandom` | 0.2.17 | MIT OR Apache-2.0 | OS CSPRNG (M10) | default |
| `x25519-dalek` | 2.0.1 | BSD-3-Clause | X25519 agreement (M10) | `static_secrets` (defaults on) |
| `ed25519-dalek` | 2.2.0 | BSD-3-Clause | Ed25519/Ed25519ph sign/verify (M10) | default (`fast`,`std`,`zeroize`) plus `digest` for RFC 8032 prehashed signatures; `sha2`/`digest` already in the reviewed graph |

`ghosts-i2p-destination` plaintext and key buffers, `ghosts-i2p-tunnel` key material, `ghosts-i2p-transport` frame buffers, `ghosts-i2p-protocol`, the root router context and Linux core storage use the same locked `zeroize` 1.9.1 with
unchanged features for M16 export, M20 snapshots and M05 temporary record buffers. No new backend or package.

Deliberately **not** enabled: `mio/log` and `mio/os-ext` (the reactor needs only
the OS selector and networking, not mio's logging or the extra pipe/Win32 APIs).
Also disabled: `sha2/asm` (and therefore `sha2-asm`), `aes_armv8`,
`ed25519-dalek/asm|batch|rand_core|serde|pkcs8|pem|legacy_compatibility`,
`chacha20poly1305/getrandom|rand_core|reduced-round`, `x25519-dalek/getrandom|serde`,
`getrandom/js`. The `reduced-round` ChaCha20 flag is *never* set: only the
full-round cipher is acceptable.

## Transitive graph (linux x86_64, normal + build edges)

`cargo tree --offline -p ghosts-i2p-crypto -e normal,build` compiles **43 dependency
crates** (44 nodes including `ghosts-i2p-crypto`); `ghosts-i2p-core` adds **`mio`**
plus already-present **`libc`** and **`zeroize`**. `Cargo.lock` records **57 external
packages / 65 total** because it also resolves optional-but-unenabled packages
(for example `const-oid` and a second `syn`); those are **not** in the build graph
and are not built. Direct/important transitive crates:

- I/O (M07): `mio`; on Unix it uses `libc` for `epoll`/`kqueue`/event-port
  syscalls. No `log`, no async runtime, no thread pool.
- RustCrypto traits: `cipher`, `crypto-common`, `digest`, `block-buffer`,
  `block-padding`, `inout`, `aead`, `universal-hash`, `poly1305`, `opaque-debug`.
- dalek: `curve25519-dalek`, `curve25519-dalek-derive` (proc-macro), `ed25519`,
  `signature`, `rand_core`.
- Support: `cfg-if`, `generic-array`, `typenum`, `subtle`, `zeroize` +
  `zeroize_derive` (proc-macro), `cpufeatures`, `getrandom`, `libc`.
- Build-only: `version_check` (via `generic-array`), `rustc_version` + `semver`
  (via `curve25519-dalek`), plus `proc-macro2`/`quote`/`syn`/`unicode-ident`.

The graph counts above are the original baseline; the M13 delta below adds two packages.

## Native / foreign-code review

Commands used: `cargo tree --offline -e normal,build`, `cargo build --offline`
with verbose output, and direct source inspection of every crate's `Cargo.toml`
and `src/` in the local registry cache.

- **`links`:** none. No crate declares `links`, so no crate injects a linked
  native archive or `cargo:` metadata to a native build.
- **`build.rs`:** five, all pure Rust and cfg-emitting. None compiles or links
  foreign code; the only subprocesses they spawn are the **Rust toolchain**
  (`rustc`) for capability/version probes, never `cc` or a C compiler:
  - `generic-array` (5 lines) uses `version_check` to detect const-generics support.
  - `curve25519-dalek` uses `rustc_version` to pick `curve25519_dalek_bits` and the
    `curve25519_dalek_backend` (`simd` on x86_64/64-bit, else `serial`/`fiat`); it
    only prints `cargo:rustc-cfg=...`.
  - `libc` runs `rustc`-based target probes (through any configured compiler
    wrapper) to emit cfg flags.
  - `proc-macro2` runs a `rustc` compile probe to detect unstable `proc_macro`
    support; `quote` runs `rustc --version` and reads the result.
- **`asm!`/`global_asm!`:** present in upstream sources but **not compiled** on the
  supported target and not by default:
  - `sha2` ships `asm!` only in `sha256/aarch64.rs` and `loongarch64_asm.rs`,
    gated behind the non-default `asm`/`asm-aarch64`/`loongarch64_asm` features.
    Its x86_64 path (`src/sha256/x86.rs`, `src/sha512/x86.rs`) uses
    `core::arch::x86_64` SHA-NI intrinsics behind runtime `cpufeatures` detection,
    with a portable soft fallback.
  - `aes` ships `asm!` only in `src/armv8/intrinsics.rs`, gated behind the
    non-default `aes_armv8` cfg. x86/x86_64 uses `src/ni/*` AES-NI intrinsics via
    `cpufeatures`; every other target uses the pure-Rust `soft` backend.
  - `curve25519-dalek`, `chacha20`, `chacha20poly1305`, `poly1305`, `sha1`, `hmac`,
    `hkdf`, `siphasher`, `zeroize`, `getrandom` contain no `asm!`.
  - Rust `core::arch` intrinsics and proc-macro code generation are Rust language
    features, explicitly allowed by `PURE_RUST.md`, not bundled foreign assembly.
- **FFI:** only `libc` (via `getrandom`), used to make OS syscalls — the allowed OS
  boundary. No crate binds a foreign crypto/compression/TLS library.
- **Dependency `unsafe`:** permitted only as reviewed Rust `unsafe` for
  optimization or the OS boundary, never as foreign code. Recorded uses include
  `siphasher` (`core::ptr::read_volatile` in a constant-time `Hash128` compare),
  `aes`/`sha2`/`poly1305`/`curve25519-dalek` (`core::arch` intrinsics and
  precomputed-table code behind runtime detection), and `getrandom`/`libc`
  (syscall wrappers). Project-owned code keeps `unsafe_code = "forbid"`.
- **Vendored/generated C:** none. No `cc`, `bindgen`, `*-sys`, or generated C.
- **Backend selection:** `curve25519-dalek` selects `simd` (AVX2/IFMA intrinsics)
  on x86_64; that path is pure Rust intrinsics, not assembly. A Rust-only
  `serial`/`fiat` backend exists and can be forced with
  `RUSTFLAGS='--cfg curve25519_dalek_backend="fiat"'` if a target review requires
  it.
- **Advisories:** no advisory is known for the pinned versions at adoption time;
  this is a local, offline statement, not a live `cargo audit` result, and must be
  rechecked against the RustSec database when online access is available.

## Known-answer and misuse testing

Each primitive is exercised with published/reference vectors, not round trips:

- SHA-1 (RFC 3174), SHA-256/512 (FIPS 180-4 `abc` and multi-block vectors).
- HMAC-SHA-256 (RFC 4231), HKDF-SHA-256 extract+expand (RFC 5869).
- SipHash-2-4 64-bit (SipHash reference empty-message vector) plus an independent
  in-test SipHash oracle over many inputs; 64- vs 128-bit output separation.
- AES-256 ECB and CBC (NIST SP 800-38A F.1.5 / F.2.5).
- ChaCha20-Poly1305 AEAD (RFC 8439 §2.8.2) including the tag, wrong-tag, wrong-AAD
  and truncated-input rejections.
- Noise `SymmetricState` protocol-name hashes reproduced from the pinned i2pd
  `InitNoiseNState`/`XK`/`XK1`/`IK` constants.
- X25519 (RFC 7748 §5.2 and §6.1), Ed25519 (RFC 8032 §7.1 TEST 1 and 2).

Constant-time comparison of tags uses `subtle::ConstantTimeEq`; secret key
material is held in dalek/`zeroize` types that wipe on drop. `getrandom` failure
returns an error and is **never** silently replaced with fallback entropy.

## Residual risks and review status

- Independent human review of the graph, features, licenses and the adapters is
  **pending**. Compiled source review here is self-audit, not approval.
- At the original M09/M10 adoption, only the Linux x86_64 target had been built;
  later cross-architecture builds cover the glibc and musl targets recorded in
  the 2026-12-20 portability section below. The `fiat`/`soft` overrides and the
  exact Rust 1.89 minimum remain untested.
- `curve25519-dalek`'s build script selects a backend by arch; the later
  architecture matrix keeps its default Rust-only selection and must be
  re-audited whenever a target/backend feature changes.
- Ed25519ph (protocol-required for some I2P signature types) is **not** provided by
  `ed25519-dalek` and has no approved provider yet; see M10 status.
- No live-network, interop or performance claim is made from this record.

Re-run and diff this record in every session that changes a version, feature,
target or lockfile. Never claim an unbuilt target is verified pure Rust.

## Known provider gaps (blockers, not approvals)

The offline registry cache used for this workspace contains the M07/M09/M10
providers above but **none** of the following reviewed implementations. They are
therefore *blocked*, not silently substituted with handwritten crypto:

| Need | Module | Status |
| --- | --- | --- |
| RSA (PKCS#1 v1.5) verification, e.g. the `rsa`/`bsa` family | M11 SU3 verifier subset | **blocked**: no reviewed crate cached; `num-bigint` is arithmetic only, and hand-rolling RSA is forbidden by `PURE_RUST.md` |
| DSA-SHA1 and ECDSA P-256/P-384/P-521 (`ecdsa`, `p256`/`p384`/`p521`, `elliptic-curve`) | M11 legacy-signature module | **blocked** as an external crate: not cached. Project-authored public-key-only ECDSA verification is shared by TLS (`src/reseed_tls.rs`) and M55 family certificates (`ghosts-i2p-crypto::ecdsa`); M55 also adds deterministic P-256 local family-claim signing over `num-bigint`, documented as a residual-risk local signing path (no constant-time claim, no new dependency) |
| Ed25519ph | M10 | **blocked**: not provided by `ed25519-dalek` |
| ElGamal / big-integer secret exponentiation | M12 / M64 | Implemented as an explicit legacy compatibility path using existing `num-bigint`; **not constant-time** and BigUint intermediates are not zeroized — documented residual risk, no new dependency or constant-time claim |

Historical note: the original provider-gap table above predates the 2026-12-20
user direction removing organization-approval gates. Under that direction
M63/M67 implemented the listed algorithms directly in pure Rust with
independent vectors, tamper tests and documented residual risk (see the M63 and
M67 sections in this record); Ed25519ph was also completed under M10. No
current scoped algorithm remains provider-blocked.

M36 adds ghosts-i2p-destination, using local ghosts-i2p-core, ghosts-i2p-protocol, ghosts-i2p-crypto and the existing reviewed zeroize 1.9.1 with default features. No external package or feature changes.

## M13 / M37 offline mapping review — 2026-12-15

Linux x86_64, rustc 1.100.1. Mapping only for offline wire testing; no
production approval. Registry sources and exact selected graph:

- https://crates.io/crates/elligator2/0.1.0 (MIT OR Apache-2.0, published
  2026-08-07, first release, SHA256 bda9a01fd3e5f7867279ca9b5104507cb2421e7987cb96af6397d84676de4af5).
  Disable defaults; no keygen, curve25519-dalek 5, RNG or x25519 features.
  Its only selected children are the following two leaves.
- https://crates.io/crates/fiat-crypto/0.3.0 (MIT OR Apache-2.0 OR BSD-1-Clause,
  published 2025-06-04, SHA256 64cd1e32ddd350061ae6edb1b082d7c54915b5c672c389143b9a63403a109f24).
  No features. Separate from dalek's existing 0.2.9 lockfile edge.
- https://crates.io/crates/subtle/2.6.1 (BSD-3-Clause, existing reviewed
  dependency; no new features). OSV queries for all three exact versions
  returned no entries. This is not assurance of security or future maintenance.

Checked both downloaded archives against registry hashes. Reviewed selected
manifest edges, no_std mapping/field source and generated Rust backend selection.
Neither new package uses links, build scripts, native objects, subprocesses,
assembly or FFI. elligator2 forbids unsafe. Uses fiat_crypto::curve25519_64
generated Rust and subtle choices for public-point operations. No scalar
operations delegated to this dependency. Upstream explicitly unaudited.
Eligibility rejection branches on discarded public candidates; bound retries
and randomize both ignored high bits with OS entropy. Standard clamped keys
as in the pinned profile have a subgroup distinguisher; no claim of uniform
traffic or censorship resistance. Do not enable production without independent
review of distribution, timing, key generation and protocol compatibility.

Standalone Rust probe: pinned 95ef8d169 tests/test-elligator.cpp decode cases
1–3 and failed_key agree. The reference treats its high-bit-set encoding input
as a full integer modulo p, whereas the crate masks bit 255. Both branches
match on the canonical field value (also obtained by decoding encoded_key).
Use only canonical generated public keys for outbound mapping. Enforce the
reference's inclusive representative bound after masking; reject low-order
DH in the existing M10 adapter. No native fallback.

## Linux process-limit OS binding (2026-12-18)

`nix` 0.31.4 (MIT) is adopted by the root daemon with
`default-features = false, features = ["resource", "process", "net"]` to apply
`limits.coresize`/`limits.openfiles` via Linux `getrlimit`/`setrlimit`,
`daemon=true` via the safe Unix `daemon(3)` wrapper, and `ifname*` interface
address lookup via the reviewed `getifaddrs` wrapper.
The selected feature uses only reviewed Rust `libc` syscall bindings at the OS
boundary; it adds no native library, `links` key, compiler subprocess or crypto
implementation. `nix`'s build script only emits cfg flags and was already
present in the offline lock via the workspace dependency graph; the lockfile
change adds only the root crate edge (later enabling `net` adds the existing
locked `memoffset` edge for the same wrapper). Project code remains
`unsafe_code = "forbid"`.
Apply failures (for example requests above the inherited hard limit) fail daemon
startup rather than clamping silently.

## Linux SIGTSTP/SIGCONT signal binding (2026-12-18)

`signal-hook` 0.3.18 (`Apache-2.0/MIT`) is adopted by the root daemon with
`default-features = false` to register the reviewed `flag::register_usize`
actions for `SIGTSTP`/`SIGCONT` when `unix.handle_sigtstp=true`. The selected
features omit iterator/channel/extended-siginfo support, so `build.rs` compiles
no C and adds no native library, `links` key, compiler subprocess or crypto
implementation. The crate contains the reviewed Unix signal-registration libc
calls internally; project code remains `unsafe_code = "forbid"`. The offline
lock update adds only the `signal-hook` package and reuses the already locked
`signal-hook-registry` 1.4.9 and `libc`. Signal handlers only update the shared
atomic online state; transport disconnects/resumes run later on the daemon poll
loop.

## Linux Slint UI dependency (2026-12-16)

`ghosts-i2p-ui` adopts `slint` 1.19.1 and build-only `slint-build` 1.19.1 from the
local Cargo cache for the Linux desktop client and SystemTrayIcon support. This
is a UI-only dependency; core/protocol crates do not depend on Slint. The UI
crate denies `unsafe_code`; Slint's generated platform/vtable code contains its
own macro-level allow. Slint's license files (royalty-free/software/GPL options)
must be reviewed for distribution before release. No network is used at build
or test time.

## Legacy interop arithmetic adoption (2026-12-16)

- `num-bigint` 0.4.8 (MIT OR Apache-2.0) added to `ghosts-i2p-crypto` from the
  local offline cache for SU3 RSA-raw verification and ElGamal modular
  arithmetic. No `links`, native code, build script or foreign backend. RSA
  verification uses public values; ElGamal decryption/k generation and M64
  ECIES-P256 scalar multiplication use secret exponents/scalars through generic
  big integers, so constant-time side-channel behavior is not claimed and
  remains a residual risk for production legacy traffic.
- `curve25519-dalek` 4.1.3 is now a direct dependency of `ghosts-i2p-crypto` (it was
  already transitively present via `x25519-dalek`, same license/features) for
  RedDSA and blinding group operations.
- At that step no TLS provider had yet been added; see the pure-Rust TLS/X.509
  reseed provider section below for the later user-authorized adoption.
  `ring`/AWS-LC/native TLS remain unused.


## Pure-Rust TLS/X.509 reseed provider (2026-12-17)

User-authorized adoption after dependency/backend review for online HTTPS
reseed (`ghosts_i2p::reseed_tls`). The provider is self-reviewed under the project's
test-based acceptance policy; independent specialist review is not required by
the user decision, and public-network reseed validation remains open.

| Crate | Resolved version | License | Reason / selected features |
| --- | --- | --- | --- |
| `rustls` | 0.23.43 (manifest `0.23.40`) | Apache-2.0 OR ISC OR MIT | TLS 1.3/1.2 record/key-schedule engine with custom provider; `default-features=false`, `std`, `custom-provider`, `tls12` |
| `rustls-webpki` | 0.103.15 | ISC | Pure-Rust X.509 path, validity, name and usage verification; default `std` only via rustls |
| `rustls-pki-types` | 1.15.1 | MIT OR Apache-2.0 | TLS/X.509 value types and algorithm identifiers |
| `untrusted` | 0.9.0 | ISC | Bounds-checked parser primitives used by webpki |
| `webpki-roots` | 1.0.9 (manifest `1.0.7`) | CDLA-Permissive-2.0 | Built-in CA root trust anchors (static data) |

The root package also directly lists `sha2` 0.10.9, `hmac` 0.12.1,
`chacha20poly1305` 0.10.1 (`default-features=false`, `alloc`), `num-bigint`
0.4.8 and `getrandom` 0.2.17, all already present in the reviewed workspace
graph with unchanged features and licenses (MIT/Apache-2.0 variants; see the
direct table above). No new primitive backend, package version or feature was
introduced by those direct edges.

### Graph, native code and build-script review

- Normal+build graph for the workspace on linux x86_64 has **65 unique package
  nodes**. Newly added packages relative to the previous lock are `rustls`,
  `rustls-webpki`, `rustls-pki-types`, `untrusted` and `webpki-roots`.
  `once_cell` 1.21.4 was already in the lockfile and is now used by rustls.
- `cargo tree --locked --offline --edges normal,build -i ring` prints nothing;
  no `ring`, `aws-lc-rs` or `aws-lc-sys` node/feature is resolved or compiled.
  `Cargo.lock` contains a `ring` package stanza only because rustls-webpki's
  optional weak feature `alloc = ["ring?/alloc"]` records it as unactivated
  lock metadata; it is absent from the resolved tree and build output.
- No crate in this chain declares `links`, links a native archive, bundles C or
  assembly, or invokes a compiler/subprocess. `rustls`'s `build.rs` is a no-op
  for the selected features (it only emits a cfg for the disabled `read_buf`
  nightly feature). `rustls-pki-types`, `rustls-webpki`, `untrusted` and
  `webpki-roots` have no build script. `rustls-webpki`'s `ring_algs.rs` is not
  compiled. Dependency `unsafe` is limited to reviewed Rust internals (for
  example `once_cell` synchronization and a localized IPv6 transmute in
  `rustls-pki-types`); project code remains `unsafe_code = "forbid"`.
- Advisories are not live-checked offline; recheck pinned versions before
  release. The built-in `webpki-roots` data reflects the crate version and may
  lag CA changes until updated.

### Provider composition, tests and limits

- `CryptoProvider` supplies `TLS13_CHACHA20_POLY1305_SHA256` plus TLS 1.2
  `ECDHE_RSA/ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256`, X25519 and
  Ed25519/ECDSA/RSA-PSS/RSA-PKCS1 signature schemes. Primitives are composed from
  existing reviewed RustCrypto/dalek adapters (`sha2`, `hmac`, `chacha20poly1305`,
  `x25519-dalek`, `ed25519-dalek`, `getrandom`). RSA PKCS#1 v1.5 and RSA-PSS
  verification is project-authored public-key-only padding/`num-bigint`
  exponentiation code. The optional local HTTPS I2PControl server also accepts
  operator-provided Ed25519 or RSA PKCS#8/PKCS#1 keys; RSA-PSS server signing
  uses `num-bigint` secret exponentiation without a constant-time claim. These
  are documented residual risks, not a reviewed low-level crypto provider.
- Default tests include RFC 8032 Ed25519 verification and OpenSSL-generated RSA
  PKCS#1 (SHA-256/384/512) and RSA-PSS (salt length 0/32) known-answer vectors,
  plus provider metadata assertions. Opt-in local loopback tests
  (`GHOSTS_I2P_RUN_REFERENCE_TESTS=1`) run OpenSSL TLS 1.3 servers with RSA,
  Ed25519 and ECDSA P-256/P-384/P-521 certificate chains, verify HTTP response
  retrieval, and assert an untrusted root fails closed. No public network is used.
- Supported: TLS 1.3 and TLS 1.2 (TLS 1.2 uses RFC 7905
  ChaCha20-Poly1305/SHA-256 with ECDHE-RSA/ECDSA), X25519, RSA 2048–8192-bit
  `rsaEncryption` keys, Ed25519 keys and NIST P-256/P-384/P-521 uncompressed EC
  keys, certificate signatures RSA PKCS#1/PSS SHA-256/384/512, Ed25519 and
  ECDSA SHA-256/384/512, CertificateVerify Ed25519/ECDSA-NISTP*/RSA-PSS/PKCS1.
  Unsupported and fail-closed: RSA-PSS SPKI keys, RSA <2048 bits, compressed or
  other EC curves, AES-GCM/CBC suites and all other cipher suites. Local OpenSSL
  TLS 1.2 RSA + ChaCha20-Poly1305 interop is covered by an opt-in loopback test. Online reseed traffic is
  not validated against public endpoints yet. ECDSA verification is
  project-authored public-key-only arithmetic over `num-bigint` (same residual
  timing/review posture as RSA padding, no secret exponents). HTTPS I2PControl
  server tests cover Ed25519 and RSA chains with authenticated requests and
  wrong-password rejection.

## M55 router-family P-256 arithmetic — 2026-12-19

M55 reuses the already-recorded `num-bigint` 0.4.8, `sha2` 0.10.9 and `hmac`
0.12.1 dependencies (no manifest/lockfile or feature change). The ECDSA
P-256/P-384/P-521 public-key verification previously embedded in
`src/reseed_tls.rs` moved into `ghosts-i2p-crypto::ecdsa`; `src/reseed_tls.rs`
continues to use it for TLS certificate chains and known-answer/OpenSSL interop
tests pass. M55 adds project-authored deterministic RFC 6979 P-256/SHA-256
signing for local router-family membership claims and P-256 SPKI/certificate
parsing in `ghosts-i2p-netdb::family`. Like the local TLS RSA signing path, this
uses generic big-integer secret arithmetic without a constant-time claim and is
limited to local operator family keys (not remote-triggered identity signing);
independent specialist review remains a documented residual risk. Legacy
identity DSA/ECDSA verification/signing remains blocked above.

## M63 legacy identity signatures — 2026-12-20

M63 adds no dependency, feature, lockfile or backend change. DSA-SHA1, NIST
ECDSA P-256/P-384/P-521 and RSA PKCS#1 v1.5 signing/verification/key generation
are project-authored pure-Rust code over the already-adopted `num-bigint`,
`sha1`, `sha2`, `hmac`, `sha2::Sha*`, `getrandom` and `zeroize` crates. They are
validated against independent OpenSSL/Python vectors plus negative/tamper cases
and are legacy compatibility paths only, never the default for new identities.
`num-bigint` secret exponent/scalar operations are not constant-time and
BigUint intermediates are not zeroized; that residual risk is explicitly
recorded. Per the 2026-12-20 user direction, implementation proceeds without
external organization approval, using tests and documented residual risk.

## M67 GOST and post-quantum providers — 2026-12-20

M67 adds one direct production dependency edge and no new package: `sha3`
0.10.9 (MIT OR Apache-2.0), already locked via the `xtask` `rpm` stack, is now
listed by `ghosts-i2p-crypto` with default features for SHA3-256/512 and
SHAKE128/256. Local source review of `sha3-0.10.9`: `#![forbid(unsafe_code)]`,
no `build.rs`, no `links`, no native archive, no `asm!`, no FFI and no
subprocesses; it sits purely in Rust. `Cargo.lock` only adds the
`ghosts-i2p-crypto -> sha3` edge; the package set/graph is otherwise unchanged.
Per the user's test-based acceptance direction, no external organization
approval was required.

Streebog-256/512, GOST R 34.10-2012 (CryptoPro-A and TC26-A-512), FIPS 203
ML-KEM-512/768/1024, the PQ Noise initializers and the PQ handshake/ratchet
framing are project-authored pure-Rust code over existing locked
`num-bigint`/`sha3`/`sha2`/`getrandom`/`zeroize` crates. Independent
C++/OpenSSL/Python-derived vectors cover hashes, signatures, key generation,
encapsulation, decapsulation, implicit rejection and Noise protocol constants;
negative/tamper/length tests and live loopback NTCP2/SSU2 ML-KEM-768 exchanges
are included. Secret GOST big-integer operations and ML-KEM polynomial
arithmetic use ordinary modular integer code without a constant-time claim;
the residual local side-channel risk is documented. No native, C/C++, FFI,
assembly or provider fallback exists, and no ML-KEM/GOST crate was added.

## xtask packaging-only dependency review — 2026-12-17

`rpm` 0.20.0 (`Apache-2.0 OR MIT`) is adopted **only by the Rust `xtask` build
tool** to emit `.rpm` packages without shell scripts or `rpmbuild`. It is not a
dependency of the daemon, UI or any production crate. Selected feature:
`default-features = false, features = ["gzip-compression"]` (no PGP signature
stack, no chrono, no liblzma/zstd/bzip2 native bindings). `flate2` 1.1.11 uses
the pure-Rust `zlib-rs` backend.

The offline lock update added 15 packages to `Cargo.lock` (not to the
production graph): `rpm`, `base64` 0.22.1, `enum-display-derive` 0.1.1,
`enum-primitive-derive` 0.3.0, `itertools` 0.14.0, `keccak` 0.1.6, `md-5`
0.10.6, `nom` 8.0.0, `num` 0.4.3 and its `num-complex`/`num-derive`/`num-iter`/
`num-rational` support crates, `sha3` 0.10.9, and `syn` 1.0.109. All are MIT or
Apache-2.0/MIT; none declares a `links` key or native build script requirement,
and `rpm` source contains no `unsafe` or subprocess execution. Existing locked
crates (`flate2`, `zlib-rs`, `digest`, `sha1`, `sha2`, `zeroize`, proc-macro
helpers) are reused unchanged. Packaging output is validated by reopening it
with the same pure-Rust parser and by independent `bsdtar -tf` listing.


## Multi-architecture packaging portability — 2026-12-20

This change adds no new package or version to `Cargo.lock`; it adds only direct
edges between already-locked crates and enables one existing feature:

- `nix` 0.31.4 (MIT, already reviewed above) gains the `fs` feature on the root
  crate and `ghosts-i2p-core` so Linux storage, pidfile and control-log opens use
  `nix::fcntl::OFlag::bits()` instead of hard-coded x86_64 `O_*` constants.
  `nix` uses reviewed Rust `libc` syscall bindings at the OS boundary and still
  has no `links` key, native archive, or foreign crypto/compression backend.
- `ghosts-i2p-ui` directly depends on already-locked `i-slint-common = "=1.19.1"`
  with `default-features = false, features = ["fontconfig-dlopen"]`. This
  unifies Slint/fontique's fontconfig feature onto dynamic loading so
  `ghosts-i2p-ui` does not hard-link `libfontconfig` across architectures. It adds
  no package version; host `ldd` now shows only `libgcc_s`, `libm` and `libc`
  for the UI binary. Desktop runtime libraries remain declared in package
  metadata because Slint/winit load display/font modules at runtime.
- `xtask` directly depends on already-locked `sha1` 0.10.7 and `sha2` 0.10.9
  for APK per-file SHA-1 checksums and compressed-data SHA-256 `datahash`.
  These are the same reviewed RustCrypto packages used by production crates
  (no `asm` feature enabled), used only by the packaging tool; no native
  library or shell script is added.
- `Cargo.lock` changes are limited to the `ghosts-i2p-core -> nix`,
  `ghosts-i2p-ui -> i-slint-common`, and `xtask -> sha1`/`sha2` edges. Workspace
  application code remains `unsafe_code = "forbid"`; the daemon/UI dependency
  graph adds no `links` crate, `cc`, bindgen, native TLS, `ring` or `aws-lc`.
- Target-specific backend check for the packaged Linux architectures:
  `sha2` default features = `["std"]` (no `asm`, `asm-aarch64` or
  `loongarch64_asm`), `sha1` default = `["std"]` (no `asm`/`loongarch64_asm`),
  `aes` is built without the opt-in `aes_armv8` cfg (portable soft backend on
  aarch64), and `curve25519-dalek` keeps its default Rust selection. These
  settings are the same across all cross-compiled targets.
- Cross builds used Rust 1.100.1 std targets plus external cross GCC drivers
  only as linkers/sysroots: distro cross GCC packages for aarch64/riscv64/
  loongarch64 glibc and Bootlin stable glibc toolchains for armv7/i686/
  powerpc64le/s390x, with Rust's self-contained musl CRT/libc for musl targets.
  Foreign-architecture binaries were not executed in this environment; full
  target-distribution runtime/security validation remains an external gate.

## Bundled GeoIP compression edge — 2026-12-21

The root daemon crate adds a direct edge to already-locked `flate2` 1.1.11
(MIT/Apache-2.0) with `default-features = false, features = ["rust_backend"]`
to read the embedded gzip-compressed DB-IP Lite country dataset. This adds no
new package version to `Cargo.lock`; only the `ghosts-i2p -> flate2` edge.
`flate2`'s `rust_backend` uses pure-Rust `miniz_oxide` + `crc32fast`, has no
native library or `links` key, and the decoder is bounded by the existing
64 MiB decompressed-byte, 512-byte line, 2,000,000-row and 300-country limits
in `src/geoip.rs`. The gzip file is compiled into the binary with
`include_bytes!`; no network, update check, subprocess or external lookup is
performed. The dataset is DB-IP Lite under CC BY 4.0 (see
`contrib/geoip/README.md` and `THIRD_PARTY_LICENSES.md`); country display names
come from the MIT-licensed umpirsky/country-list fixture.
