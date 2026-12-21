# Identities and cryptography

## The problem

In an overlay network, a participant's network address can change at any time,
and a router may be reachable through several transports or behind NAT. We still
need to answer three questions securely:

1. **Who is this router or destination?** A packet claiming to come from a peer
   must be tied to a stable cryptographic identity.
2. **Can I trust the public keys and addresses in a record?** A directory entry
   must be signed and checked before use, otherwise anyone could publish fake
   addresses or keys.
3. **How do we communicate without inventing new cryptography?** We need
   well-scoped key agreement, encryption, signatures and hashing with strict
   encoding rules and no unsafe native fallbacks.

## The I2P solution

### Router identity and RouterInfo

A router identity contains public key material and a certificate. Its
**RouterHash** is derived from the identity and is used in the NetDb and
transport handshakes. A signed **RouterInfo** binds the identity to:

- a publication/expiry timestamp,
- transport addresses such as NTCP2 TCP and SSU2 UDP,
- static transport keys and router options/capabilities.

Peers verify the signed envelope, freshness window, signature and address fields
before admitting the record. The transport handshake separately proves possession
of the private key, preventing an attacker from merely copying a public
RouterInfo to impersonate the router.

### Destination identity

A **destination** is the cryptographic endpoint used by applications. It is
independent of router identity and is not tied to one router or IP address.
Its hash is used as a NetDb key and in destination-addressed protocols. A
destination can have multiple active leases pointing at inbound tunnel gateways.

### Modern cryptography

I2P's modern cryptography includes SHA-256-based hashing/MACs, AES and
ChaCha20-Poly1305 symmetric encryption, X25519 key agreement, Ed25519
signatures, Noise transcript operations, RedDSA/blinding and Elligator2,
ECIES-X25519-AEAD ratchet sessions, layered tunnel encryption, and SU3 RSA-raw
signature verification for bootstrap archives. Legacy ECIES-P256/AES-256-CBC
blocks and explicit legacy bootstrap providers are restored under M64 for
compatibility, and legacy DSA/ECDSA/RSA identity signing and key records are
implemented in pure Rust under M63. GOST R 34.11/34.10 and FIPS 203 ML-KEM
hybrid identities are implemented under M67. Legacy identities are
compatibility paths only, use non-constant-time big-integer arithmetic, and are
never selected for new identities.

## How Ghosts-I2P implements it

- **M01/M02 wire and text formats** use checked cursors, explicit endianness,
  fixed-width hash/ID types and bounded I2P Base64/Base32 encoding. This prevents
  malformed lengths, truncation and ambiguous encodings from entering the signed
  structures.
- **M09/M10 crypto foundations** wrap reviewed Rust primitives (`sha2`, `hmac`,
  ChaCha20-Poly1305, X25519, Ed25519) behind protocol-specific modules and
  explicit nonce/transcript contracts.
- **M16 identity and certificates** parse modern identities/certificates,
  compute hashes and verify all implemented signing types through pure-Rust
  verifiers: Ed25519/Ed25519ph, RedDSA, DSA-SHA1, NIST ECDSA P-256/P-384/P-521,
  RSA compatibility types 4–6 and GOST R 34.10 CryptoPro-A/TC26-A-512. Unknown
  key types fail closed. Modern and hybrid private-key records, legacy key
  records/offline delegation (M63) and B33 daily offline keys (M65) have
  explicit bounded import/export paths.
- **M17 RouterInfo** parses signed envelopes, validates transport addresses and
  constructs signed records. **M18 LeaseSet** verifies standard, encrypted and
  meta LeaseSets with lease windows and DatabaseStore key binding.
- **M11/M12/M64 compatibility subsets** restore what bootstrap and old-record
  compatibility require: the SU3 RSA-raw SHA-512 verifier plus X.509
  issuer/key extraction, fixed-width ElGamal block operations, bounded ElGamal
  precomputation and ECIES-P256/AES-256-CBC blocks with explicit legacy
  bootstrap providers; M63 adds DSA/ECDSA/RSA signing/verification and legacy
  key records, and M65 adds B33 daily offline-key records and offline LeaseSet2
  builders.
- **Private key storage** lives in the daemon's private M05 store. The parent must
  not be group- or world-writable, the store directory is mode `0700`, and
  records are mode `0600` with atomic replacement and locks.

Ghosts-I2P never accepts a native TLS, `ring`, AWS-LC or assembly fallback. The
policy is recorded in [PURE_RUST.md](../PURE_RUST.md).

## Failure modes and limits

- Malformed signatures, wrong key sizes, expired/future records and algorithm
  confusion are rejected with explicit errors.
- Router-family certificates and `trust.family` are active under M55: family
  certificates are P-256 X.509 PEM files whose issuer CN names the family, and
  RouterInfo claims carry an ECDSA P-256/SHA-256 `family.sig` over lowercase
  family || identity hash. Missing/mismatched family material fails startup;
  invalid claims for known families fail admission. This uses the shared
  project-authored P-256 verification arithmetic also used for HTTPS/TLS
  certificate chains. Legacy DSA/ECDSA/RSA identity signatures use dedicated
  pure-Rust compatibility verifiers under M63 (RSA identity types 4–6 use a
  project-defined representation because reference i2pd has no RSA identity
  verifier).
- The ElGamal, ECIES-P256 and legacy signature/GOST compatibility subsets use
  big-integer modular exponentiation/P-256 scalar multiplication via
  `num-bigint` and are not claimed to be constant-time; ML-KEM uses ordinary
  integer polynomial arithmetic without a constant-time claim. These remain
  recorded residual risks for legacy/post-quantum paths.
- `trust.hidden` suppresses publication of the local RouterInfo and its lookup
  responses, but authenticated transport handshakes still reveal identity to
  trusted peers. It is a publication policy, not an anonymity guarantee.

Read the module details in [M10](../M10.md), [M11](../M11.md),
[M12](../M12.md), [M16](../M16.md), [M17](../M17.md) and
[M18](../M18.md). Next: [Network database and bootstrap](network-database.md).
