# Security model and limitations

Ghosts is experimental and must not be described as providing anonymity or
production-grade privacy. This page summarizes the intended security
boundaries, what the tests prove, and what remains externally unverified.

## Threat and trust assumptions

- The local OS user is trusted for the daemon process and private store; the
  store rejects group/world-writable parents, requires exact `0700` directories
  and `0600` regular records, and uses locks/atomic replacement.
- Network peers are untrusted. Parsing is bounded, lengths are checked, trailing
  bytes are rejected, timestamps use bounded skew windows, and replay caches are
  enforced where protocols require them.
- RouterInfo/LeaseSet records are cryptographically verified before admission.
  Untrusted records cannot overwrite valid state arbitrarily or allocate
  unbounded state.
- The control socket is local to the user's runtime directory and supports
  bounded requests plus optional token authentication and TLS 1.3 listener
  certificates. Validation never mutates state on failure and responses avoid
  secret values.

## Explicit trust and hidden modes

`trust.enabled` plus a nonempty `trust.routers` list restricts connection
admission, direct sends, tunnel candidates and control peer connections to the
listed RouterHashes. Changes require restart. Loopback tests cover trusted and
untrusted NTCP2 and SSU2 admission, including rejection after SessionConfirmed
and dropped untrusted data.

`trust.hidden=true` requires enabled trust and suppresses local RouterInfo
publication and lookup responses. Trusted handshakes still exchange identities
so peers can authenticate; hidden mode is a publication policy, not a claim of
network-level anonymity. Family trust (`trust.family`) is not implemented and
fails closed.

## Cryptographic policy

Project code forbids `unsafe`, C/C++/FFI, native TLS, `ring`, AWS-LC and
assembly protocol implementations. Online reseed uses pure-Rust TLS 1.3 with
certificate verification and trusted roots; TLS 1.2 and disabled verification
fail closed. Legacy DSA/ECDSA, ECIES-P256 and B33 offline keys are outside
scope. The ElGamal compatibility subset uses a big-integer implementation that
is not claimed to be constant-time, and timing/secret-erasure review remains a
residual deployment risk.

## What has been verified

- Offline unit, property/boundary, truncation, corruption and negative tests
  across the workspace.
- Loopback live tests for NTCP2/SSU2 handshakes and data, NetDb exchange,
  tunnels, destinations, ratchet/garlic delivery, streaming, client listeners,
  persistence, config reload, trust and NAT/relay flows.
- Optional local reference tests against i2pd/OpenSSL-derived vectors and
  loopback peers behind explicit environment gates. Ordinary tests never
  contact the public network.

## What remains unverified or blocked

- Public-network interoperability with Java I2P/i2pd and public reseed
  validation.
- Real systemd/KDE sessions and cross-distribution package installation.
- Package signing/repository publication and independent security audit.
- Production anonymity guarantees; the network itself and external libraries
  can leak metadata, and no claim is made beyond the documented protocol and
  loopback evidence.
- UI polish and real GPU/frame benchmarking; unavailable legacy families remain
  explicitly unsupported rather than silently downgraded.
