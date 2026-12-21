# Getting online: NAT traversal and bootstrap

## The problem

A router has two independent “getting online” problems:

1. **Reachability behind NAT/firewall:** inbound TCP/UDP connections may not
   work until a port mapping exists or peers coordinate through an introducer.
   A router also needs to know whether its advertised address is reachable
   before treating itself as publicly usable.
2. **Bootstrap without a directory:** before the router knows any peers it
   cannot query the NetDb or build tunnels. It needs a trusted signed seed
   archive fetched safely over HTTPS or imported locally, with verification
   that cannot be bypassed.

These mechanisms must be bounded and fail-safe: malicious SSRF URLs, forged
archives, decompression bombs, rogue gateways or unbounded NAT retries must not
compromise the host or block the poll loop.

## How Ghosts-I2P solves it

### NAT-PMP and UPnP IGD (M53)

- **NAT-PMP** codecs/client implement gateway discovery, public-address
  request, mapping add/renew/delete and bounded refresh lifecycle with injected
  transport for offline tests.
- **UPnP IGD** implements bounded discovery/XML/SOAP parsing and mapping
  lifecycle using a pure-Rust private-gateway HTTP transport. Discovery input
  is untrusted data: parser limits, private/SSRF checks and mapping cleanup are
  enforced.
- The live daemon can enable NAT-PMP with `--nat-pmp GATEWAY_IPV4`; `nat_tick`
  renews maps and removes mappings on shutdown/expiry. The CLI also maps the
  listener port when a gateway transport is enabled.
- SSU2 contributes its own NAT mechanisms: PeerTest probes whether an address
  is reachable, relay tags/RelayRequest/RelayIntro/RelayResponse arrange
  hole punching, and path challenges confirm/promote reachability. These are
  bounded and expire with their pending tables.

### Signed reseed and TLS 1.3/1.2 (M25)

`ghosts-i2p-netdb::reseed` and `src/reseed_tls.rs` solve bootstrap:

- Parse `.su3` with bounded ZIP/RouterInfo extraction and traversal-safe names.
- Verify the mandatory RSA-raw SHA-512 signature against trusted signer CN/key
  certificates; reject missing/unknown signers.
- Validate HTTPS URLs against SSRF rules (scheme/host/address policy),
  redirect/retry limits and response size caps.
- Fetch with a pure-Rust TLS 1.3/1.2 provider using verified certificate chains
  (RSA, Ed25519 and NIST P-256/P-384/P-521 ECDSA) and trusted roots
  (`rustls-webpki`/`webpki-roots`), with no `ring`, AWS-LC or native TLS
  fallback; TLS 1.2 uses RFC 7905 ECDHE-RSA/ECDSA ChaCha20-Poly1305/SHA-256.
- Support local signed SU3 files, bounded local ZIP archives of individually
  verified RouterInfos, comma-separated HTTPS URL lists, optional HTTP
  CONNECT/SOCKS5 fetch proxies and redirect policy; `reseed.yggurls` is
  validated/round-tripped for compatibility but Yggdrasil mesh fetching is not
  active.
- Require `--certs DIR` for `--reseed FILE` or `--reseed-url URL`; imported
  RouterInfo records enter the validated NetDb store, not an unchecked list.

### GeoIP attribution (offline)

Peer country display is also an online-privacy concern. GeoIP reads a bundled
offline DB-IP Lite country range database embedded in the daemon (or an
operator-supplied local MaxMind GeoLite2 CSV directory override), never performs
network/DNS lookups, never downloads updates, and leaves
private/loopback/reserved addresses as `Unknown`. Peer and NetDb snapshots
attach country codes only from that local offline data; Settings Clear disables
attribution for the current daemon run.

## Failure modes and limits

- Unsupported TLS cipher suites/curves, non-HTTPS active reseed URLs, disabled
  verification, bad certificates, forged SU3, wrong signer CN/key, archive
  traversal and decompression bombs fail closed.
- NAT mappings are bounded/renewed/cleaned up; gateway/XML/SOAP/SSRF attacks
  are rejected with limits. Live controlled-gateway and real router NAT
  behavior remain external validation gates because they require real network
  equipment/drivers.
- `ssu2.proxy` accepts unauthenticated SOCKS5 (`socks://`/`socks5://`) URLs and
  relays SSU2 over a bounded UDP ASSOCIATE association; local loopback proxy
  tests cover the handshake and proxied data path. Public reseed servers and
  public-network interoperability are not contacted by ordinary tests and
  remain explicitly unverified until an operator approves a controlled public
  test.

See [M25](../M25.md), [M30](../M30.md), [M53](../M53.md),
[Guide: running](../guide/running.md) and [M03](../M03.md) for time handling.
