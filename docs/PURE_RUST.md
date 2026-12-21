# Pure-Rust implementation policy

## Meaning of the requirement

All ghosts-i2p application logic, protocol code, cryptographic/compression/TLS
implementations, tooling, and test harness code must be Rust. Rust crates are
allowed; **a Rust wrapper over another language is not a Rust implementation**.
Dependencies and their transitive dependencies must satisfy this requirement.

No linking to i2pd, OpenSSL/LibreSSL, libsodium, zlib, miniupnpc,
native TLS, `ring`, `aws-lc-sys`, C/C++ post-quantum implementations, bundled
assembly algorithm implementations, SWIG, cgo, or other foreign implementation
backends. No foreign-language scripts added for tests/builds. Configuration,
Markdown, JSON/TOML/YAML, licenses, byte fixtures, and generated HTML markup are
data, not additional implementation languages. No JavaScript UI is planned.

### OS and compiler boundary

"Pure Rust" here excludes foreign **application/library implementations**, not
the operating system itself. Rust `std`, socket APIs, OS entropy, filesystem
operations, and Rust bindings to platform system calls are allowed. They can
ultimately use libc, system DLLs, kernel code, or compiler runtime routines.
Rust compiler-generated machine instructions and Rust architecture intrinsics
are not another source implementation language. Do not claim the executable or
its entire OS contains literally zero non-Rust code.

Project-owned code forbids `unsafe`. Dependencies may require reviewed Rust
`unsafe` for platform primitives or optimized code. If an upstream dependency
ships optional assembly, use and verify a Rust-only backend/feature set; reject
it if that cannot be guaranteed for each supported target. Calling an OS API
through Rust is not permission to outsource encryption to a native library.

A stronger interpretation prohibiting every OS library/runtime call would not
be the normal Rust userspace-router model and requires a different target and
scope. The plan explicitly does not promise that interpretation.

## Candidate building blocks, not approved dependencies

The workspace used **only Rust's standard library** through M08. M09/M10 adopt the
first external crates under the review recorded in `docs/DEPENDENCIES.md` (RustCrypto
and dalek primitives plus OS-backed `getrandom`); M07 later added the OS selector
`mio` under the same record. The remaining names below are
candidates to investigate, not pinned, audited or endorsed selections. Versions,
maintenance status, feature flags, target behavior and licenses must be checked
when adopting them. Do not assume defaults are acceptable.

| Need | Candidate direction | Required checks |
| --- | --- | --- |
| Async sockets/timers | `mio` (adopted for M07); Rust platform I/O adapters | transitive source and target backends; bounded concurrency; OS calls only; no async runtime |
| Errors/bytes/config | `thiserror`, `bytes`, `serde`, `toml`, `clap` where useful | minimal dependencies/features; manual wire codecs remain bounded |
| Hash/KDF/MAC | RustCrypto `sha1`, `sha2`, `hmac`, `hkdf`, Rust SipHash | portable backend; SHA-1 only for protocol-mandated legacy compatibility |
| AEAD/AES | RustCrypto `chacha20poly1305`, `chacha20`, `aes`, `cbc` | Rust-only backends, exact nonce/AAD/padding conventions, known-answer tests |
| Modern keys | `x25519-dalek`, `ed25519-dalek`, `curve25519-dalek` | canonical encoding, low-order inputs, verification strictness, backend source |
| Legacy signatures | M63 self-authored pure-Rust DSA/ECDSA/RSA over existing `num-bigint`/`sha1`/`sha2`/`hmac` | independent OpenSSL/Python vectors; legacy constant-time residual risk documented; no new dependency |
| ElGamal / special curve encodings | reviewed Rust big-integer/curve components | M12/M64 explicit legacy compatibility uses existing `num-bigint`; generic big integers are not constant-time for secret exponents, documented residual risk and no new-identity fallback |
| GOST / post-quantum | M67 self-authored pure-Rust Streebog/GOST R 34.10 and FIPS 203 ML-KEM over existing `num-bigint` and locked `sha3` | independent OpenSSL/Python/C++ vectors; non-constant-time residual risk documented; no native/assembly fallback |
| Compression/archives | `miniz_oxide`, pure-Rust `flate2` backend, constrained `zip` | disable native codecs and default features that add them; expansion and path limits |
| HTTP client/server | `hyper`/`http`/`httparse` or comparable Rust components | no automatic native TLS; protocol/header limits; no DNS/privacy leaks |
| Secrets/randomness | `zeroize`, OS-backed `getrandom`/Rust RNG adapter | secrets never logged; OS RNG failure is fatal; no fallback entropy |
| Testing | standard Rust tests, reviewed `proptest`, Rust mutation harness | no C++ libFuzzer; deterministic seeds confined to tests |

Avoid adding a dependency merely to save a few lines of simple checked parsing.
Prefer reviewed primitive implementations over handwritten crypto even when
protocol-specific composition still needs local Rust code and review.

## TLS provider review and adoption (2026-12-17)

**`rustls` alone does not guarantee pure-Rust cryptography.** Common providers
use `ring` or AWS-LC, which violate this project's implementation rule. Native
TLS, OpenSSL, or reqwest defaults must not slip in through HTTP clients either.

The user authorized adopting a reviewed pure-Rust TLS provider for online
HTTPS reseed after dependency/backend review. Online reseed now uses
`ghosts_i2p::reseed_tls::TlsReseedTransport`, a thin pure-Rust TLS 1.3/1.2 client
built on `rustls` 0.23.43 with a project-local `CryptoProvider`. Default rustls
features (including `aws_lc_rs`, `ring`, `logging` and `prefer-post-quantum`)
are disabled; only `std`, the empty `custom-provider` marker and `tls12` (for
the local TLS 1.2 ChaCha20-Poly1305 suite) are enabled. `rustls-webpki` 0.103.15 (with
`rustls-pki-types` 1.15.1 and `untrusted` 0.9.0) verifies X.509 chains,
validity, hostnames/SNI and server-auth usage; `webpki-roots` 1.0.9 supplies
the built-in CA roots. No native TLS, `ring` or AWS-LC code is enabled or
compiled; the lockfile's optional `ring` reference from rustls-webpki's weak
`alloc` feature does not appear in `cargo tree` or the build output.

The custom provider composes reviewed workspace primitives:

- X25519 ephemeral key exchange via `ghosts-i2p-crypto::modern::x25519`
  (`x25519-dalek`), rejecting low-order shared secrets.
- `TLS_CHACHA20_POLY1305_SHA256` via `chacha20poly1305` and SHA-256/HMAC/HKDF
  via `sha2`/`hmac`, with rustls TLS 1.3 key schedule/record framing and
  RFC 7905 TLS 1.2 ChaCha20-Poly1305 record framing.
- Ed25519 certificate and CertificateVerify signatures via `ed25519-dalek`
  strict verification.
- RSA certificate verification via `num-bigint` public modular exponentiation
  and Rust SHA-2 digests: RSA PKCS#1 v1.5 and RSA-PSS (including arbitrary PSS
  salt lengths and SHA-256/384/512) for 2048–8192-bit `rsaEncryption` keys.
- ECDSA certificate verification for NIST P-256/SHA-256, P-384/SHA-384 and
  P-521/SHA-512: public-key-only curve arithmetic over `num-bigint` with
  on-curve/range/DER checks, accepting uncompressed points and TLS ECDSA
  CertificateVerify schemes.
- OS entropy through `getrandom`; no fallback entropy.
- Optional local HTTPS I2PControl server signing: Ed25519 PKCS#8 keys via
  `ed25519-dalek`, and RSA PKCS#8/PKCS#1 keys with RSA-PSS signing over
  `num-bigint` public/private modular exponentiation for operator-provided certs.

Supported TLS scope is intentionally narrow and fails closed otherwise: TLS
1.3 and TLS 1.2 (ECDHE-RSA/ECDHE-ECDSA ChaCha20-Poly1305/SHA-256), X25519 only,
ChaCha20-Poly1305/SHA-256 only, `rsaEncryption`, Ed25519 or NIST
P-256/P-384/P-521 EC leaf/issuer keys, and Ed25519, ECDSA, RSA-PSS or RSA-PKCS1
CertificateVerify schemes. RSA-PSS SPKI keys, RSA keys under 2048 bits, other
TLS 1.2 cipher suites and all other cipher suites are unsupported. Certificate and hostname
verification are mandatory; there is no insecure verifier, plaintext fallback,
skipped hostname check, native TLS or foreign crypto backend.

The RSA PKCS#1/PSS padding, RSA-PSS signing and ECDSA curve verification are
project-authored code, not externally reviewed primitives; RSA signing uses
generic big-integer secret exponentiation without a constant-time claim, and
independent specialist review is not required by the user's test-based
acceptance policy but remains a documented residual risk. M55 shares the
P-256/P-384/P-521 verification arithmetic through `ghosts-i2p-crypto::ecdsa` and
adds deterministic P-256 local family-claim signing over the same locked
`num-bigint`/`sha2`/`hmac` dependencies (RFC 6979 vectors and opt-in OpenSSL
family-certificate interop covered; no new dependency or foreign backend).
Known-answer tests cover RSA
PKCS#1/PSS and Ed25519; opt-in local OpenSSL TLS 1.3 interop tests cover RSA,
Ed25519 and ECDSA P-256/P-384/P-521 server chains, and local OpenSSL TLS 1.2
RSA/ChaCha20-Poly1305 interop covers the TLS 1.2 suite, including untrusted-root
rejection. Public-network reseed validation remains open. Future TLS-enabled features must
reuse this reviewed provider path rather than add a foreign backend.

If a future requirement needs an unsupported algorithm:

1. Record an open security/dependency blocker with evidence.
2. Continue offline/local-fixture interoperability using independently verified
   signed SU3 material and fresh laboratory identities.
3. Keep the unsupported path fail-closed. Do not use plaintext reseed, skip
   verification, disable certificate checks, or add a C fallback.
4. Ask for a separate decision before committing to substantial new TLS/crypto
   engineering.

SU3 signature verification and HTTPS certificate/hostname verification protect
different trust boundaries. Neither is a substitute for the other. The
reference's optional/disabled reseed verification defaults are not ghosts-i2p policy.

## Self-authored legacy/GOST/PQ provider decision (2026-12-20)

Per the user's 2026-12-20 direction, no external organization approval is a
prerequisite: when a required algorithm has no cached reviewed crate, the
project implements it in pure Rust from published specifications, validates it
with independent vectors and negative/tamper tests, and records residual risk
instead of blocking or adding a native backend. Under this decision M63 adds
self-authored DSA-SHA1, ECDSA P-256/P-384/P-521 and RSA PKCS#1 v1.5 over
existing `num-bigint`/`sha1`/`sha2`/`hmac`; M67 adds self-authored Streebog,
GOST R 34.10-2012 and FIPS 203 ML-KEM-512/768/1024. `sha3` 0.10.9, already
present in the lock via `xtask`, is now a direct production dependency of
`ghosts-i2p-crypto` for SHA-3/SHAKE; its local source forbids `unsafe_code`, has no
build script, `links`, assembly or FFI, and no new package/version was added.
Secret big-integer and polynomial operations are not constant-time and are
documented as residual risk for legacy/explicit compatibility paths. Future
unsupported algorithms still fail closed rather than falling back to foreign
code.

## Required adoption record

Before adding each dependency, record in a decision/audit document:

- Exact version, source URL, license, maintenance/advisory status and reason.
- Default features disabled where appropriate; explicit selected features.
- Full transitive graph per supported target and important feature combination.
- Which crates have `links`, a `build.rs`, native archives, generated sources,
  `asm!`/`global_asm!`, FFI, vendored code, backend/target selection, or subprocesses.
- Source review outcome. A Rust `build.rs` is permitted only when its actions
  satisfy this policy; a manifest without `links` is not proof of purity.
- Known-answer tests, misuse properties, timing/secret handling, independent
  review, and accepted residual risks for security-sensitive packages.

**Adoption records:** `docs/DEPENDENCIES.md` covers the M07 `mio` selector, the
M09/M10 RustCrypto, dalek and `getrandom` set, the M25 pure-Rust TLS/X.509
provider chain, the M63 self-authored legacy signature implementation, the M67
GOST/ML-KEM plus direct `sha3` edge, and the 2026-12-20 Linux architecture/APK
portability edges. Per the user's test-based acceptance decision (2026-12-20),
no external organization approval is required; implemented algorithms must be
pure Rust, validated with independent vectors/tests and document residual risk.
Keep the record in sync with every lockfile/feature/target change.

## Linux architecture portability (2026-12-20)

The Linux cfg gates are no longer restricted to x86_64: storage, daemon,
control, client-service and UI paths compile on all packaged Linux
architectures (x86_64, aarch64, riscv64, armv7, i686, powerpc64le, s390x and
loong64). Architecture-specific constants were removed: storage and control
file opens use reviewed `nix::fcntl::OFlag` flag bits, process limits convert
through `rlim_t` for 32-bit targets, and `xtask` APK metadata handles 32-bit
`usize` sizes. The Slint UI enables `fontconfig-dlopen` through the already
locked `i-slint-common` graph so no target libfontconfig development link is
needed. Default dependency features remain free of assembly backends: `sha2`
`asm`/`asm-aarch64`/`loongarch64_asm` and `sha1` `asm`/`loongarch64_asm` are
not enabled, `aes_armv8` is not set (portable soft AES on aarch64), and
`curve25519-dalek` uses its Rust backend selection. `xtask` uses the already
reviewed `sha1`/`sha2` crates for APK checksums; no new package, `links` key,
native library, compiler subprocess, C/C++ or FFI backend was added for
multi-architecture packaging. Only x86_64 host runtime tests are executed
locally; foreign binaries are cross-built and structurally checked, not run
here.

Useful Rust/Cargo evidence (in addition to inspecting sources and build logs):

```text
cargo metadata --locked --format-version 1
cargo tree --locked --edges normal,build,dev,features
cargo build --locked --verbose
```

These commands do not prove a graph is pure Rust by themselves. A future Rust
`xtask` should check the approved graph, build script/links declarations, banned
backends, licenses and known advisories, with source-review records for exceptions
at the OS boundary. Do not build an insecure pattern-matching "proof" that merely
searches for crate names ending in `-sys`.

Keep `Cargo.lock` tracked. Review lockfile and feature changes in every session.
Re-run backend/target checks when introducing a new platform, feature, compiler,
or dependency update. Never claim an unbuilt target is verified pure Rust.
