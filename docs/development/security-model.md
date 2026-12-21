# Security model and limitations

## The problem

A privacy-focused router must assume hostile network input and cannot rely on
hidden native libraries or unverified “secure” defaults. At the same time, the
project is experimental and cannot claim production anonymity or audited
security. We need to state clearly:

- what assets and boundaries we try to protect;
- how parsing, storage, trust policy and cryptography enforce them;
- what was tested offline/loopback;
- what remains unverified, blocked or explicitly out of scope.

## How Ghosts-I2P addresses it

### Trust boundaries and input handling

- **Local OS user:** trusted for the daemon and private store; the store
  rejects group/world-writable parents, requires exact `0700` directories and
  `0600` single-link records, uses `O_NOFOLLOW` checks, atomic replace and a
  lock to prevent duplicate daemons.
- **Network peers:** untrusted. All wire parsing uses bounded lengths, checked
  arithmetic, strict trailing-byte rejection, freshness windows, replay caches
  and explicit state-machine limits. Signed RouterInfo/LeaseSet records are
  verified before store admission.
- **Control clients:** bounded JSON-RPC with optional password tokens and
  optional TLS 1.3 listener certificates; validation never mutates state on
  failure and responses redact secrets/private paths.
- **UI process:** disposable and less-trusted view/control client; it can only
  send validated RPCs and cannot directly own keys, sockets or files.

### Policy controls

`trust.enabled` + `trust.routers` restricts connections, direct sends, tunnel
candidates and control peer-connect requests to canonical RouterHashes.
`trust.family` additionally trusts routers whose signed `family`/`family.sig`
RouterInfo claim verifies against a loaded P-256 family certificate held in the
i2pd `family/` layout; invalid signatures for known families are rejected at
admission/connection, unknown claims grant no membership, missing/mismatched
family material fails startup, and the same admission/selection paths enforce
both lists. Changes require restart. Loopback tests cover trusted/untrusted
NTCP2 and SSU2 admission, family-member sessions and dropped untrusted data.

`trust.hidden=true` requires trust, suppresses local RouterInfo publication and
lookup stores, and still permits authenticated trusted handshakes. It is not an
anonymity guarantee.

Proxy destination policy and address-book subscriptions are bounded and
fail-closed: HTTP clearnet traffic is rejected unless explicitly routed through
a configured `http://*.i2p` outproxy; SOCKS clearnet requests are rejected
unless `socksproxy.outproxy.enabled=true` routes them through the configured
local upstream SOCKS5 proxy with bounded handshake/relay buffers; subscription
updates are untrusted, transactional, capped (2 MiB raw / 1 MiB host text),
cannot override trusted local hosts and retry/refresh on bounded timers. `reservedrange=true` enforces public endpoint checks by
default; explicit `reservedrange=false` permits loopback/private endpoints for
controlled local networks while still rejecting unspecified, broadcast and
multicast addresses. SSU2 outbound proxy mode validates unauthenticated SOCKS5
URLs, wraps datagrams to the authenticated SOCKS5 relay association, accepts
only non-fragmented relay-origin replies and rejects direct packets while
proxied; Relay/PeerTest direct-only probes are disabled. Unsupported or retired
compatibility settings fail closed rather than silently weakening policy.
Active bounded compatibility paths include mesh transport/reseed (M66),
`floodfill=true` (M54), router-family policy (M55), web console/i18n (M60),
legacy ElGamal precomputation/ECIES-P256 blocks (M64), legacy identity/GOST/PQ
support (M63/M67), torrent/BOB services (M61/M62) and destination
nicknames/encrypted LeaseSet policy (M56). Tunnel-section explicit/trusted peer
selection and ordering-key rules are applied to exploratory and
per-destination tunnel construction (conflicting policies fail closed);
`i2cp.dontPublishLeaseSet=true` builds unpublished LeaseSets and blocks
publication, and configurable ratchet receive tag windows stay within 24–800
positions. With `unix.handle_sigtstp=true`, reviewed
`signal-hook` actions only update an atomic online state; SIGTSTP/SIGCONT
disconnect and resume transports on the poll loop without releasing keys,
control listeners or local service sockets.

### Cryptographic and implementation policy

- No project-authored `unsafe`, C/C++/FFI implementations, native TLS, `ring`,
  AWS-LC or assembly protocol backends.
- Online reseed uses pure-Rust TLS 1.3/1.2 with certificate verification and
  trusted roots; disabled verification and unsupported cipher suites fail
  closed.
- M63 implements legacy DSA-SHA1, NIST ECDSA P-256/P-384/P-521 and RSA
  PKCS#1 v1.5 signing/verification, legacy key records and offline delegation;
  M67 implements Streebog/GOST R 34.10 and FIPS 203 ML-KEM with PQ Noise and
  transport/ratchet integration; M64 restores ECIES-P256/AES-256-CBC blocks,
  bounded ElGamal fixed-base precomputation and explicit offline bootstrap
  providers. These legacy/post-quantum paths use generic big-integer or integer
  arithmetic without a constant-time claim and some intermediates are not
  fully zeroized; timing and secret-erasure risk remains a documented residual
  deployment risk. Default router/identity paths continue to use Ed25519 and
  ECIES-X25519. M65 adds bounded B33 offline key records (transient seeds
  zeroized, daily blinded RedDSA verification, invalid signatures fail closed)
  and encrypted-LeaseSet blinded-name resolution with verified destination
  caching. M68 bounds SAM/I2CP option parsing and live session sharing, rejects
  HTTP Host/URI ambiguity and dynamic hop-by-hop header leakage, maps SOCKS
  policy/command errors to proper reply codes and never exposes destination
  private keys through control detail. M66 restricts Yggdrasil reseed transport
  plaintext HTTP to literal IPv6 mesh-range endpoints and continues to verify
  downloaded SU3 archives against trusted signers; mesh endpoint validation
  rejects non-mesh privileged/test ranges.

### Evidence and verification

Offline tests cover truncation/corruption/boundary cases, crypto vectors,
storage permissions/locking, protocol state machines, config/reload/control
and trust policy. Loopback live tests cover NTCP2/SSU2 handshakes and data,
NetDb exchange, tunnel builds/data, destinations, ratchet/garlic delivery,
streaming, client listeners, persistence and NAT/relay flows. Optional local
i2pd/OpenSSL comparison tests are behind explicit environment flags; ordinary
tests never contact the public network.

## Failure modes and unverified scope

- **Public-network interoperability and anonymity properties are not
  validated.** Do not use Ghosts-I2P for anonymity-sensitive traffic.
- Public reseed validation, real systemd/KDE sessions, cross-distro package
  installs, package signing/repository publication and independent security
  review remain external gates.
- Timing/confirmation attacks, malicious applications, OS compromise,
  third-party library behavior and network-level metadata leaks are outside
  what loopback tests can prove.
- Unsupported or retired compatibility options fail closed rather than
  silently downgrading security.

See [PURE_RUST.md](../PURE_RUST.md), [PARITY-REVIEW.md](../PARITY-REVIEW.md) and
[PROGRESS.md](../PROGRESS.md).
