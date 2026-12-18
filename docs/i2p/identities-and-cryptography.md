# Identities and cryptography

I2P separates identity from location. A router or destination proves possession
of a private key and publishes a signed structure containing the public key and
reachable addresses. Other routers verify the signature before trusting the
record.

## Router identities and RouterInfo

A router identity contains its public keys and certificate. The router hash is
derived from the identity and is used in the NetDb and transport handshakes.
Ghosts uses modern Ed25519 identities and X25519 static keys.

A **RouterInfo** binds:

- the router identity,
- publication/expiry timestamps,
- one or more transport addresses (NTCP2 TCP and/or SSU2 UDP),
- signed options and capabilities.

Address records include the router's transport static key and are checked for
freshness and address policy before use. In private/loopback tests, a synthetic
public address may be advertised while the actual socket listens on loopback.

The router's own identity is persisted in a private storage root created with
mode `0700`; keys are never written outside that root and access requires a
non-group/world-writable parent directory.

## Destination identities

A destination is the endpoint identity used by client applications. It is
separate from the router identity and is not inherently tied to one router.
Destinations can have multiple concurrent sessions and leases.

The destination hash is derived from the destination public key material. Local
destination private keys are persisted in the protected `destinations` record.
The address book resolves `.i2p` names from local hosts entries; Ghosts does not
perform DNS lookups for names.

## Cryptographic building blocks

Ghosts uses reviewed Rust crates for primitives and keeps protocol-specific
logic inside `ghosts-crypto` and the protocol crates:

| Purpose | Modern mechanism |
| --- | --- |
| Hashing / MACs | SHA-256, HMAC, HKDF, SipHash |
| Symmetric encryption | AES and ChaCha20-Poly1305 adapters |
| Noise transcripts | I2P-specific hash/key/nonce evolution |
| Key agreement | X25519 |
| Signatures | Ed25519 and Ed25519ph variants |
| Blinding / privacy | RedDSA, key blinding, Elligator2 |
| Destination sessions | ECIES-X25519-AEAD ratchet |
| Tunnel encryption | Layered AES data cells |
| Reseed trust | SU3 RSA-raw SHA-512 verification |

Legacy compatibility is deliberately narrow: the SU3 RSA verifier subset and
ElGamal operations exist for bootstrap/document compatibility, while legacy
DSA/ECDSA identities, ECIES-P256 and B33 offline keys fail closed. The policy
is documented in [PURE_RUST.md](../PURE_RUST.md).

## Certificates and family metadata

I2P certificates attach optional metadata to identities, including blinded
keys and family claims. Ghosts parses and validates modern certificates and
lease types. `trust.family` is not implemented yet because family certificate
verification depends on ECDSA/legacy certificate checks that remain outside the
modern supported boundary; configuring it fails closed rather than relaxing
trust.

## Key handling rules

- Private keys are zeroized or held in restricted storage containers where
  documented.
- Logs and control snapshots are redacted; paths and identifiers are bounded.
- Shared-secret or key material is never accepted from untrusted wire input
  without length and authenticity checks.
- Cryptographic failures return explicit errors; there is no native TLS,
  `ring`, AWS-LC or assembly fallback.
- ElGamal modular exponentiation uses a big-integer crate and is not claimed to
  be constant-time; this is a recorded residual deployment risk for that legacy
  subset.
