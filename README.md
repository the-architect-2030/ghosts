# ghosts

An independent, incremental **pure-Rust rewrite of i2pd**.

**Current status: early foundation implementation. This is not an I2P router and
provides no anonymity protection.** M01/M02/M06/M07/M08/M09 implementations and
M05's initial Linux x86_64 storage backend are complete; M03, M04, M10, M12, M13, M16–M24, M26–M29, M31–M37 and M50 are partial.
M11 is blocked on a reviewed signature provider.
Independent human review remains pending. No I2P routing protocol is implemented.

**M01 / D01–D08** is implemented in
[`ghosts-core::wire`](crates/ghosts-core/src/wire.rs): bounded readers/writers,
checkpoints/subcursors, complete-consumption checks, explicit endian integer
codecs, bounded length-prefixed fields, checked output sizing and distinct
public hash/ID types. No external crates or unsafe code. See the
[M01 API contracts and audit record](docs/M01.md) and [tests](crates/ghosts-core/tests/).

[M02 encodings](docs/M02.md) now include bounded Base64/Base32 encoder/decoder,
strict canonical validation and classic `.b32.i2p` formatting/parsing. [M03](docs/M03.md)
has bounded SNTP endpoint supervision but needs automatic runtime wiring. [M04](docs/M04.md)
has a bounded core configuration schema, typed destination policies, ACL handling,
stored snapshots and audited 193-option/34-parameter inventories; full compatibility
is still incomplete. [M05 storage](docs/M05.md) adds private locked roots, bounded
versioned records, atomic replacement, corruption detection and safe copy/removal.
Other filesystem targets and independent review remain open.

[M06](docs/M06.md) provides privacy-safe structured logging, aggregate counters
and hierarchical resource/rate budgets. [M07](docs/M07.md) has a tested cooperative
Future/channel/timer/CPU-worker kernel with bounded async send and a sendable
`CpuSubmitter`, plus a `mio`-backed edge-triggered I/O reactor with socket adapters
and an autonomous event-loop driver. [M08](docs/M08.md) adds a dependency-free
RFC 1951/1952 DEFLATE/
gzip decoder and stored encoder, bounded HTTP URL/request/response/chunked parsing
that rejects ambiguous body lengths, and traversal-safe bounded ZIP extraction
(SU3 signature trust stays M25).

[M09](docs/M09.md) adds the reviewed symmetric/Noise foundation in
[`ghosts-crypto`](crates/ghosts-crypto/): SHA-1/256/512, HMAC-SHA-256, HKDF-SHA-256,
SipHash-2-4, raw AES-256 ECB/CBC, ChaCha20 and ChaCha20-Poly1305, a bounded AEAD
nonce counter and the I2P Noise `SymmetricState` transcript with the pinned
initializers. [M10](docs/M10.md) adds OS-only entropy, X25519 and pure Ed25519; it
stays **partial** because Ed25519ph has no reviewed provider yet. [M16](docs/M16.md)
starts [`ghosts-protocol`](crates/ghosts-protocol/) with the identity/certificate
container, exact identity hashing, the signing/crypto type and key/signature length
tables, online Ed25519/X25519 key import/export and strict Ed25519 verification; it is **partial** because
legacy/Ed25519ph verifiers are provider-blocked, and [M11](docs/MODULES.md) is
**blocked** on a reviewed pure-Rust signature provider. [M17](docs/M17.md) parses
bounded RouterInfo records and checks network ID, publication time, signatures and transport address fields.
[M18](docs/M18.md) parses legacy and standard LeaseSet2 records and checks
Ed25519 signatures, delegated signing keys and lease expiry. [M19](docs/M19.md)
adds offline I2NP codecs and bounded database payload parsing. [M20](docs/M20.md)
adds offline locked router snapshots and [M21](docs/M21.md) adds UTC routing
keys, bounded DHT buckets and nearest-peer queries. [M22](docs/M22.md) and
[M23](docs/M23.md) add validated storage and offline lookup coordination.
[M24](docs/M24.md) adds offline peer histories and diversity checks. [M26](docs/M26.md)
adds bounded queues and session supervision without starting a transport.
[M27](docs/M27.md) exercises an offline NTCP2 handshake and encrypted frames
with synthetic peer fixtures. [M28](docs/M28.md) and [M29](docs/M29.md)
add SSU2 data protection, ACKs and reassembly. [M31](docs/M31.md) and [M32](docs/M32.md) exercise fixed-size tunnel layers and outbound short build records offline. [M33](docs/M33.md) connects those layers to offline tunnel packet framing and reassembly. [M34](docs/M34.md) schedules synthetic outbound builds and rotation. [M35](docs/M35.md) exercises bounded transit forwarding. [M36](docs/M36.md) handles garlic bundles, pre-established legacy AES tags and encrypted return receipts. [M37](docs/M37.md) exercises offline [Elligator2](docs/M13.md) Noise IK wire frames, rotating established sessions, Noise N router lookups and one-time replies. [M12](docs/M12.md) checks bootstrap framing; ElGamal secret operations remain blocked. Reference interoperability remains unverified.

**Your default workflow is now two modules per continuation.** Partial/blocked
modules are reported honestly rather than counted as complete. This preference
is recorded in `AGENTS.md` for future sessions.

## Rewrite size and time

- Reference checkout: i2pd **2.61.0**, commit `95ef8d1692f9c95b12757ba9851d955ec6689755`.
- **74 main C++ implementation files**, 156 source/header files, approximately
  **77,229 physical lines** across router, clients, daemon, and Windows integration.
  Localization, wrappers, tests, and packaging are additional work.
- **56 planned logical rewrite modules**, grouped into **10 planned production
  crates**. This is a work breakdown, not a claim that 56 Rust files will suffice.
- Useful limited alpha: approximately **1,800–3,200 engineering hours**.
- Full scoped feature parity and hardening: approximately **5,211–10,770 hours**,
  including integration/rework reserve. These are preliminary estimates, not a
  delivery promise or an assumption that AI makes the work instantaneous.

At 30 focused hours/week, that is roughly **14–25 months for the limited alpha**
and **40–83 months for full scoped parity**. At 10 hours/week, roughly **41–74
months** and **120–248 months**, respectively. See the assumptions and narrower
milestones before choosing a target. Small daily tasks are feasible; completing
one entire protocol module per day generally is not.

## Start here

1. [Complete rewrite plan](docs/PLAN.md): scope, architecture, milestones,
   estimates, dependency order, testing, risks, and release gates.
2. [56-module backlog](docs/MODULES.md): source mapping, effort, prerequisites,
   implementation slices, and acceptance criteria for every module.
3. [Daily workflow and first 30 sessions](docs/DAILY.md): how to implement and
   review one small part per session.
4. [Source inventory](docs/INVENTORY.md): what was counted and where it maps.
5. [Pure-Rust rules](docs/PURE_RUST.md): dependency restrictions, TLS/crypto
   blockers, and audit requirements.
6. [Progress ledger](docs/PROGRESS.md): current state and the next task.

## Run the offline CLI

From `ghosts/`, with Rust 1.89 or newer (edition 2024; std file-lock requirement):

```text
cargo run --offline -- --status
cargo run --offline -- --check-config < main.ini
cargo test --offline --workspace --all-targets
cargo test --offline --workspace --doc
cargo test --offline --release --workspace --all-targets
cargo fmt --all -- --check
cargo clippy --offline --workspace --all-targets -- -D warnings
```

The workspace has been tested on the installed compiler; the declared 1.89
minimum still needs a dedicated toolchain check. `ghosts-crypto` (RustCrypto,
dalek, `getrandom`) and `ghosts-core` (the `mio` OS selector) carry the reviewed
external dependencies in
[docs/DEPENDENCIES.md](docs/DEPENDENCIES.md). The default command only prints status.

`--check-config` accepts the [M04 subset](docs/M04.md) of main INI settings on stdin (64 KiB maximum). It only validates the input.

On Linux x86_64, choose a **new** directory under a trusted, non-group-writable
parent. These [M50](docs/M50.md) commands use network ID 2 and never contact peers:

```text
cargo run --offline -- --init-offline "$HOME/ghosts-store"
cargo run --offline -- --check-offline "$HOME/ghosts-store"
cargo run --offline -- --refresh-offline "$HOME/ghosts-store"
```

The directory contains unencrypted private keys. Init refuses existing directories.
Check verifies the signed snapshot without refreshing it. Refresh preserves the
identity and updates its unpublished descriptor.

## Slint offline inspector

With standalone Slint Viewer 1.19.1, preview the empty dashboard from `ghosts/`:

```text
slint-viewer -p ui ui/dashboard.slint
```

To inspect an existing store, pipe the Rust CLI's verified snapshot directly:

```text
cargo run --offline -- --snapshot-offline "$HOME/ghosts-store" | slint-viewer -p ui --load-data - ui/dashboard.slint
```

The dashboard shows a point-in-time projection: network ID, descriptor size
and UTC signing date. The CLI verifies the identity; the viewer trusts its input.
No keys, hashes or storage paths are sent to the viewer. This preview uses
an external development tool and does not embed Slint in the executable.

## Incremental development

Keep the existing C++ router intact. Build ghosts independently and compare wire
behavior through fixtures and separately running reference routers. There is no
C++ bridge, FFI migration layer, or fallback to i2pd inside the Rust executable.

For a future session, ask:

> Read ghosts/AGENTS.md and ghosts/docs/PROGRESS.md. Continue the next two-module
> batch, using only Rust. Respect dependency gates, add/run tests, and record
> partial/blocked work and the next batch. Do not start live-network tests.

See [NOTICE.md](NOTICE.md) for licensing, attribution, and upstream policy.
