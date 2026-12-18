# Status and scope

Ghosts is a separate pure-Rust rewrite of i2pd behavior, aligned with the modern
I2P protocol rather than the historical compatibility surface. It does not link
to, wrap or modify the parent C++ implementation, and it does not present
scaffolding as completed protocol support.

## Implemented scope

The active Linux modern core contains 49 module IDs. The current ledger marks
**45 complete** and **4 partial or restricted**:

| Module | Status | Remaining boundary |
| --- | --- | --- |
| M11 | RSA-SU3 verifier subset complete | DSA/ECDSA legacy verification and signing out of scope |
| M12 | ElGamal subset complete | Legacy ECIES-P256 out of scope |
| M25 | Local SU3/ZIP and pure-Rust TLS 1.3 HTTPS reseed complete | TLS 1.2 and public-network reseed validation remain external |
| M53 | UPnP IGD/NAT-PMP complete including live SSDP discovery/config | Mesh/interface selection out of scope; live controlled-gateway validation external |

The remaining 45 module scopes cover wire primitives, cryptography, NetDb,
transports, tunnels, destinations, streaming, datagrams, client interfaces,
the daemon and the desktop client. “Complete” means the documented offline and
loopback tests pass within the stated scope; it does not replace independent
security review or public interoperability testing.

## Configuration compatibility

The main i2pd configuration catalog is tracked in [M04](M04.md). Ghosts does
not accept unknown or deferred options silently:

- **34 supported** options are parsed, validated and exposed where applicable.
- **142 deferred** options fail closed as unsupported.
- **14 deprecated** options are explicitly rejected.

`reseed.verify=false` and similar security downgrades are rejected outright.
Changing trust policy, listen endpoints, network identity, data directory or
address-family settings requires a restart; the listed log, bandwidth, SNTP,
persistence and transit settings can be reloaded live.

## Out of scope or explicitly retired

The project deliberately excludes:

- Windows, Win32, Haiku, macOS and BSD platform integrations.
- Post-quantum cryptography, GOST, BOB, the web console and torrent support.
- Legacy DSA/ECDSA identities, legacy ECIES-P256 and B33 offline keys.
- Mesh/Yggdrasil interface selection and native library fallbacks.
- TLS 1.2 support and any verification bypass for online reseed.

## External validation gates

Several things are implemented but cannot be proven by offline tests alone:

- Public-network interoperability with Java I2P and i2pd peers.
- Public SU3 reseed over TLS 1.3 and certificate trust distribution.
- Real systemd/KDE user-session and cross-distro package installation tests.
- Package signing and repository publication.
- Production GPU/frame benchmarking and remaining UI polish.

The [parity review](PARITY-REVIEW.md) and [progress ledger](PROGRESS.md) track
these gates as work items rather than hiding them behind completion counts.
