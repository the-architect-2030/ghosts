# Status and scope

Ghosts-I2P is a separate pure-Rust rewrite of i2pd behavior, aligned with the modern
I2P protocol rather than the historical compatibility surface. It does not link
to, wrap or modify the parent C++ implementation, and it does not present
scaffolding as completed protocol support.

## Implemented scope

The active Linux modern core contains 49 module IDs. The current ledger marks
**49 / 49 implementation-complete** within documented modern Linux scopes.
The full-parity work is tracked in **M54–M69 (16 modules: 15 complete
[M54–M61, M62, M63, M64, M65, M66, M67, M68], 1 partial [M69], 0 blocked, 0
unstarted/deferred)**, giving a combined **65-module ledger: 64 complete, 1
partial, 0 blocked, 0 unstarted/deferred; remaining 1/65 = 1.5% by module
count** (started 65/65 = 100%; complete 64/65 = 98.5%). Legacy
DSA/ECDSA/RSA identity signatures/key records (M63), GOST/Streebog and
FIPS 203 ML-KEM providers with PQ Noise/NTCP2/SSU2/ratchet integration (M67)
are implemented in pure Rust. Public-network reseed/interoperability, public PQ
peer validation and live controlled-gateway validation remain external
deployment gates.

“Complete” means the documented offline and loopback tests pass within the
stated scope; it does not replace independent security review or public
interoperability testing.

## Configuration compatibility

The main i2pd configuration catalog is tracked in [M04](M04.md). Ghosts-I2P does
not accept unknown or retired/unsupported options silently:

- **177 supported** options are parsed, validated and exposed where applicable.
- **0 deferred** options remain; all non-rejected catalog keys are supported.
- **16 rejected/aliases** options are explicitly rejected.

`reseed.verify=false` and similar security downgrades are rejected outright.
Changing trust policy, listen endpoints, network identity, data directory or
address-family settings requires a restart; the listed log, bandwidth, SNTP,
persistence and transit settings can be reloaded live.

## Full-parity expansion (2026-12-18)

The router/daemon target is now full i2pd feature parity in pure Rust. The
main configuration catalog classification is complete (**177 supported / 0
deferred / 16 rejected legacy aliases**), including proxy/shared-destination
policies, interface selection, address-book subscriptions and platform
compatibility keys. The expansion module breakdown and estimates are in
[FULL-PARITY.md](FULL-PARITY.md) and [MODULES.md](MODULES.md). Previously retired/out-of-scope areas under [FULL-PARITY.md](FULL-PARITY.md)
are complete for router/daemon parity: GOST/PQ (M67) and legacy
DSA/ECDSA/RSA identities (M63) are complete; floodfill (M54), router-family
policy (M55), the bounded
multi-page web console/i18n (M60), legacy ElGamal/ECIES-P256 blocks with
precomputation (M64), B33 offline keys/blinded-name runtime (M65) and client
option matrices/I2PControl detail (M68), BOB command/tunnel service (M62) and
Yggdrasil mesh transport/reseed (M66) and the full bounded torrent service
(M61) are complete; public tracker/peer/DHT interoperability remains an
external deployment validation gate. Native/C++/
FFI/native-TLS/assembly fallbacks and
verification bypasses remain forbidden. Router/daemon parity is complete;
only M69 Slint UI polish remains partial.

## External validation gates

Several things are implemented but cannot be proven by offline tests alone:

- Public-network interoperability with Java I2P and i2pd peers.
- Public SU3 reseed over TLS 1.3/1.2 against live i2pd mirrors (bundled
  certificate trust and default mirror URLs now ship, but live validation
  remains external).
- Real controlled UPnP/NAT-PMP gateway behavior.
- Real systemd/KDE user-session and cross-distro package installation tests.
- Package signing and repository publication.
- Production GPU/frame benchmarking and remaining UI polish.

The [parity review](PARITY-REVIEW.md), [feature and module checklist](feature-checklist.md)
and [progress ledger](PROGRESS.md) track these gates as work items rather than
hiding them behind completion counts.
