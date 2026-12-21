# Network database and bootstrap

## The problem

A new router starts with no map of the network. It needs to find other routers
to connect to, and later find destinations' LeaseSets before it can send them
messages. A central directory would be an easy target for censorship,
surveillance or outage, and peers can lie: they can return stale records, forged
records or endless lists of fake peers.

So the network needs:

1. A distributed way to store and find signed records.
2. A routing structure that keeps lookups bounded and spreads data across
   participants.
3. Strict validation of every record and lookup reply.
4. A way for a brand-new router with an empty store to bootstrap.

## The I2P solution

### The NetDb is a signed distributed hash table

Routers store two main record types:

- **RouterInfo**: signed identity and transport addresses for a router.
- **LeaseSet**: signed list of inbound tunnel leases and encryption keys for a
  destination.

Keys are hashed and mapped into a **Kademlia-style DHT** using 256-bit XOR
distance. The local routing table organizes known routers into bounded buckets
by prefix and tracks their age, capability and usefulness. **Floodfill routers**
take a larger role in storing and answering lookups, while ordinary routers
still validate records before accepting them.

A lookup walks toward the key through peer hints. A reply may contain a signed
record or a **DatabaseSearchReply** suggesting other peers. Because suggestions
can be malicious, the requester filters them against local policy and keeps
lookup attempts and candidate lists bounded.

### Publication

After publishing a RouterInfo or LeaseSet, a router can request a
**DeliveryStatus** acknowledgment through a token. A receipt confirms one peer
received the message; it does not prove network-wide replication. Publication is
therefore bounded and tracked as a best-effort process rather than assumed
successful.

### Bootstrap with reseed

A new router has no routing table, and an empty DHT cannot find peers by itself.
I2P routers therefore bootstrap from signed **SU3 reseed archives** distributed
by HTTPS servers. Each archive contains RouterInfo records and is signed by a
trusted reseed signer. Certificate trust and archive verification must succeed;
an unsigned or bad archive is useless.

## How Ghosts-I2P implements it

- **M21 Kademlia** implements XOR distance, bounded buckets/prefixes, migration,
  expiry and closest-peer queries.
- **M22 NetDb store** validates signed RouterInfo/LeaseSet records, caches and
  persists them in bounded versions, expires stale entries and rejects corrupt
  records on restore.
- **M23 request coordination** is an explicit state machine: bounded pending
  keys, 16 seeds/candidates, at most five distinct attempts, 1200 ms response
  waits, a hard 9500 ms lifetime, source/attempt/key correlation and
  generation tickets so canceled lookups cannot accept late replies.
- **M24 peer profiles and selection** track age-based peer behavior, provider
  diversity and selection policy. M55 adds verified P-256 family certificates,
  signed RouterInfo `family`/`family.sig` claims and family-based trust checks.
- **M25 reseed** verifies SU3 RSA signatures against trusted signer CN/key
  stores, safely extracts bounded ZIP archives and RouterInfo records, applies
  HTTPS URL/SSRF/redirect/retry policy, and performs online fetch through a
  pure-Rust TLS 1.3/1.2 adapter (`rustls` custom provider with certificate
  verification). Unsupported cipher suites and curves fail closed.
- **Live direct and encrypted tunneled lookups/publication** send
  DatabaseLookup/DatabaseStore messages to connected peers, answer direct and
  tunneled queries from the local store or a bounded SearchReply (reply delivery
  through a supplied gateway/tunnel or active outbound tunnel), and persist
  cache/profiles/address books on configured checkpoints. Tunneled RouterInfo
  lookups seal a fresh ECIES reply key/tag inside a one-way Garlic query, route
  replies through the inbound lease and accept only authenticated reply hints or
  validated signed store records.
- **M54 floodfill service** activates `floodfill=true` with `caps=f` RouterInfo
  and bounded storage/serving/replication for RouterInfo, standard, encrypted
  and meta LeaseSet records, direct/tunneled acknowledgements, closest
  floodfill replication (including next-day targets near midnight), miss and
  exploratory lookup hints, fixed-rate budgets, metrics and independent transit
  policy.
- **Trust policy** restricts which RouterHashes may connect, receive direct
  sends or be selected for tunnels when `trust.enabled` is set; `trust.family`
  allows routers with verified family membership. Invalid family signatures
  for loaded certificates fail admission, unknown claims grant no membership,
  and missing family material fails startup. Hidden mode withholds the local
  RouterInfo from publication and lookup replies.

## Failure modes and limits

- Spoofed, expired, malformed or tampered records are rejected before store
  admission.
- Lookups cannot loop or grow forever: candidate counts, distinct attempts,
  excluded peers and total lifetime are bounded.
- A SearchReply is only a hint; the requester independently validates the
  returned RouterInfo before use.
- Public-network reseed validation and interoperability with Java I2P/i2pd are
  external gates. Local signed archives and offline validation are tested; no
  default verification bypass exists.
- Unencrypted tunneled SearchReply hints are not accepted; the live path uses
  authenticated encrypted replies and signed stores without relaxing source
  correlation. Reference peers remain an external gate in [M23](../M23.md) and
  the [parity review](../PARITY-REVIEW.md).

See [M21](../M21.md), [M22](../M22.md), [M23](../M23.md), [M24](../M24.md)
and [M25](../M25.md). Next: [Transports](transports.md).
