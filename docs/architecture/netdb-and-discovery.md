# NetDb and discovery inside Ghosts-I2P

## The problem

The live daemon must turn I2P's conceptual distributed directory into
concrete, bounded operations:

- keep a validated local store of RouterInfo/LeaseSet records across restarts;
- answer direct queries without blocking the poll loop;
- run iterative lookups with timeouts and deduplication;
- select diverse, reachable peers for tunnels;
- bootstrap from signed SU3 archives without hanging or leaking SSRF targets;
- enforce explicit trust/hidden policy without corrupting stored records.

## How Ghosts-I2P solves it

### RouterEngine composition

`RouterEngine` in `src/engine.rs` owns the router identity, validated NetDb
store, Kademlia routing table, peer-profile store, lookup/publication
request state and transport supervisor. It exposes bounded methods for:

- identity/descriptor access and refresh (`Router::refresh` preserves published
  addresses and produces a newly signed RouterInfo);
- NetDb admission (`admit_router`, `admit_lease_set`) and lookup
  (`get_router`, `get_lease_set`, `stored_routers`);
- persistent cache/profile load/save;
- transport session reservation/establishment/disconnect and frame enqueue;
- request ticket progress (`requests.step`, direct router/LeaseSet queries).

Keeping this state in one owned engine lets the live loop borrow protocol state
without sharing locks across threads.

### Live lookup and answer path

When a direct `DatabaseLookup` arrives in an established session:

1. Verify the requested key/type and reply route; encrypted/tunneled replies
   use the same bounded answer and rate-budget path.
2. For LeaseSet keys, answer with standard, encrypted or meta LeaseSet
   DatabaseStore records if present.
3. For RouterInfo/Normal lookups, return the local RouterInfo only if hidden
   mode is not active, otherwise the validated NetDb record; floodfill Normal
   lookups also fall back to stored LeaseSets.
4. If no record exists, a floodfill returns a bounded SearchReply with up to
   three closest trusted floodfills (excluding requester/excluded/local peers);
   exploratory floodfill lookups return up to sixteen closest non-floodfill
   hints. Non-floodfill exploratory/router misses retain the legacy bounded
   stored-router hint reply.

Outbound `lookup_router`/`lookup_leaseset` create a request ticket seeded from
established trusted peers and drive attempts through the request state machine.
Live direct queries are sent through `send_i2np`; search replies are validated
and only eligible peers are admitted as hints. Missing records/timed-out
attempts produce a bounded false lookup result.

`lookup_router_tunneled` requires an active outbound tunnel and inbound lease,
seeds the ticket from trusted stored routers excluding the reply gateway, and
seals each query through the one-way lookup `Registry` with a fresh ECIES reply
key/tag before sending it as a router-addressed Garlic message over the
outbound tunnel. Incoming router Garlic queries open through `RouterReceiver`;
responders wrap DatabaseStore/SearchReply messages with `ReplyKey` and route
them through `TunnelGateway` to the supplied gateway/tunnel (directly if
connected or via the sender's outbound tunnel otherwise). Replies open through
the bounded Registry, authenticate SearchReply hints and validate signed
DatabaseStore records before admission; lookups whose reply gateway is not
trusted or whose hints are unauthenticated are dropped.

### Floodfill storage, replication and budgets

`floodfill=true` sets `caps=Uf`/`Rf` on the signed local RouterInfo (preserved
through refresh) and activates `src/live/floodfill.rs`. One validated store
handler covers direct and tunnel-delivered DatabaseStore records: RouterInfo
and standard LeaseSet2 use the NetDb store, while EncryptedLeaseSet2 and
MetaLeaseSet2 use a bounded metadata cache (1024 entries / 4 MiB) enforcing
public flags, freshness, newer-published updates, conflict/stale rejection and
expiry cleanup. Store reply tokens receive direct or tunneled DeliveryStatus;
updated tokenized stores received by a floodfill are replicated without the
token to up to three closest trusted floodfills by current routing key (plus up
to two next-day targets near UTC midnight), excluding self, stored target,
source and reply gateway, via direct connections or the exploratory outbound
tunnel. Lookups answer from the same record set, return floodfill/non-floodfill
hints as above, and share fixed per-second lookup/forward/byte budgets.
`FloodfillMetrics`, RuntimeStatus/RouterInfo fields and the web status page
expose storage, forwarding, lookup, rejection and rate-limit counters. Transit
policy remains independent.

### Profiles and address book

Peer profiles age out and select candidates with observed-address hints and
diversity. Private/profile persistence is bounded and uses the configured
`persist.profiles`/`persist.netdbinterval` settings. The address book resolves
local names and persists aliases only when `persist.addressbook` is enabled.

### Reseed pipeline

`ghosts-i2p-netdb::reseed` is the offline policy engine: SU3 parser/signature
verification, trusted signer CN/key store, bounded ZIP/RouterInfo ingestion,
URL/SSRF checks, redirect and retry policy. `src/reseed_tls.rs` supplies the
pure-Rust TLS 1.3/1.2 HTTP fetch path when `--reseed-url` is used. `--reseed FILE`
and `--reseed-url URL` require `--certs DIR`; malformed/unsigned/untrusted
archives fail closed.

## Failure modes and limits

- Stored records are revalidated on restore; corrupt cache data is not used as
  identity material.
- A direct lookup response is bounded; SearchReply hints cannot cause unbounded
  recursion or bypass trust policy.
- Reseed fetch enforces HTTPS, certificate verification, URL/SSRF restrictions,
  redirect/retry bounds and supported TLS 1.3/1.2 ChaCha20 suites. Unsupported
  TLS suites/curves and no-verify modes are rejected.
- Unauthenticated tunneled SearchReply hints and public-network reseed
  validation remain tracked gaps; encrypted live tunneled RouterInfo lookups
  with authenticated reply hints/stores are implemented and loopback-tested.
- Hidden mode (`trust.hidden`) withholds local RouterInfo publication and
  self-lookup answers; trusted handshakes still authenticate peers.

See [M21](../M21.md)–[M25](../M25.md), [M17](../M17.md), [M18](../M18.md) and
`src/engine.rs`.
