# Full i2pd feature-parity roadmap (pure Rust)

## Scope decision

On 2026-12-18 the target was expanded from the bounded modern Linux core to
full i2pd feature parity for the router/daemon, implemented **only in Rust**.
The C++ implementation is never copied, linked or wrapped. The Slint UI
workstream is intentionally deferred until router/daemon parity is solid.

## Previously retired/out-of-scope areas now planned

- Full configuration catalog compatibility (all 193 catalog keys; currently
  177 supported, 0 deferred, 16 rejected runtime/legacy aliases)
- Web console and i18n (`http.*`) in pure Rust
- Torrent support (partial offline protocol core under M61) and BOB
- GOST and post-quantum features (requires approved pure-Rust providers and
  dependency review; no native/assembly fallback)
- Legacy DSA/ECDSA/RSA identity verification/signing
- Provider-reviewed GOST/PQ and remaining client/p2p surfaces (B33 offline keys/name runtime are restored under M65; client option matrices/I2PControl detail under M68)
- OpenBSD/platform option compatibility where applicable (Yggdrasil mesh
  interface/address handling is complete under M66)
- Runtime depth for proxy/shared-destination policies, SAM/I2CP option
  matrices, I2PControl configuration, NTCP2/SSU2 options, reseed ZIP/proxy and
  limits (catalog schemas are complete; see [M04](M04.md))

Legacy/crypto additions must first pass `docs/PURE_RUST.md` provider review;
until implemented those keys remain fail-closed (`UnsupportedOption`).

## Module breakdown (2026-12-19)

The remaining full-parity work is decomposed as **M54–M69** with status and
planning estimates (16 modules total: M54–M68 router/daemon parity plus M69
deferred UI completion). M54–M60, M62, M64, M65, M66 and M68 are complete and M61 has a completed
offline protocol-core slice; the combined ledger is **65 modules: 61 complete,
1 partial, 2 blocked, 1 unstarted/deferred; remaining 4/65 = 6.2% by module
count** (started 62/65 = 95.4%; complete 61/65 = 93.8%).
The full table, dependency notes and exit scope live in
[MODULES.md](MODULES.md#full-parity-expansion-modules--planning-m54m69).

## Working phases

1. Catalog/roadmap restoration and retired-key re-enablement as deferred work.
2. Transport and listener configuration (`ntcp2.*`, `ssu2.*`, `i2pcontrol.*`).
3. Complete `httpproxy.*`, `socksproxy.*`, `shareddest.*` schemas and remaining
   SAM/I2CP options (catalog schema complete: 177 supported, 0 deferred, 16
   rejected aliases; M62 restores BOB, and M68 completes the client option
   matrix, edge matrices and I2PControl detail).
4. Web console/i18n (complete under M60), BOB (complete under M62), remaining
   torrent live integration (partial offline core under M61) and top-level/
   network options.
5. Provider-reviewed pure-Rust PQ/GOST and legacy identity support (legacy
   ElGamal/ECIES-P256 blocks are complete under M64 and B33 offline keys/name
   runtime under M65).
6. Remaining limits/platform options and full config/section parity tests
   (Yggdrasil mesh transport/reseed complete under M66).
7. Only after router parity: return to deferred Slint UI polish.

Each phase follows the normal batch workflow: bounded implementation, positive/
negative/boundary/integration tests, `docs/PROGRESS.md` update, strict Clippy,
formatting, doctests, release build and a commit.
