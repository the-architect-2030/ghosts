# Full i2pd feature-parity roadmap (pure Rust)

## Scope decision

On 2026-12-18 the target was expanded from the bounded modern Linux core to
full i2pd feature parity for the router/daemon, implemented **only in Rust**.
The C++ implementation is never copied, linked or wrapped. Router/daemon parity modules M54–M68 are now complete; the Slint UI
workstream is the remaining active M69 polish track.

## Previously retired/out-of-scope areas now planned

- Full configuration catalog compatibility (all 193 catalog keys; currently
  177 supported, 0 deferred, 16 rejected runtime/legacy aliases)
- Web console and i18n (`http.*`) in pure Rust
- Torrent support (complete under M61) and BOB
- GOST and post-quantum features (complete in pure Rust under M67; no native/assembly fallback)
- Legacy DSA/ECDSA/RSA identity verification/signing (complete under M63)
- Remaining client/p2p surfaces (B33 offline keys/name runtime restored under M65; client option matrices/I2PControl detail complete under M68)
- OpenBSD/platform option compatibility where applicable (Yggdrasil mesh
  interface/address handling is complete under M66)
- Runtime depth for proxy/shared-destination policies, SAM/I2CP option
  matrices, I2PControl configuration, NTCP2/SSU2 options, reseed ZIP/proxy and
  limits (catalog schemas are complete; see [M04](M04.md))

Legacy/crypto additions remain pure Rust and are validated by independent
vectors/tests with residual risk recorded; unsupported keys still fail closed.

## Module breakdown (2026-12-19)

The remaining full-parity work is decomposed as **M54–M69** with status and
planning estimates (16 modules total: M54–M68 router/daemon parity plus M69
Slint UI polish). M54–M68 are complete and
M69 is partially implemented; the combined ledger is **65 modules: 64
complete, 1 partial (M69), 0 blocked, 0 unstarted/deferred; remaining 1/65 = 1.5%
by module count** (started 65/65 = 100%; complete 64/65 = 98.5%).
The full table, dependency notes and exit scope live in
[MODULES.md](MODULES.md#full-parity-expansion-modules--planning-m54m69).

## Working phases

1. Catalog/roadmap restoration and retired-key re-enablement as deferred work.
2. Transport and listener configuration (`ntcp2.*`, `ssu2.*`, `i2pcontrol.*`).
3. Complete `httpproxy.*`, `socksproxy.*`, `shareddest.*` schemas and remaining
   SAM/I2CP options (catalog schema complete: 177 supported, 0 deferred, 16
   rejected aliases; M62 restores BOB, and M68 completes the client option
   matrix, edge matrices and I2PControl detail).
4. Web console/i18n (complete under M60), BOB (complete under M62), torrent
   service (complete under M61) and top-level/network options.
5. Self-authored pure-Rust PQ/GOST and legacy identity support (complete:
   M63 legacy signatures/keys, M67 GOST/ML-KEM, M64 ElGamal/ECIES-P256 and M65
   B33 offline keys/name runtime).
6. Remaining limits/platform options and full config/section parity tests
   (Yggdrasil mesh transport/reseed complete under M66).
7. Return to remaining M69 Slint UI polish (the only partial module).

Each phase follows the normal batch workflow: bounded implementation, positive/
negative/boundary/integration tests, `docs/PROGRESS.md` update, strict Clippy,
formatting, doctests, release build and a commit.
