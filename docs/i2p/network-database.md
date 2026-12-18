# Network database and bootstrap

The **NetDb** stores signed RouterInfo records and LeaseSets. Routers need
current records to dial peers, build tunnels and deliver messages to
destinations. Ghosts layers a validated local store, Kademlia routing table,
lookup request state machine, peer profiles and reseed on top of one another.

## Kademlia routing

Router hashes are 256-bit identifiers. Distance is XOR distance over those
identifiers, and the routing table organizes peers into bounded buckets by
prefix. Operations include insertion, update, expiry, removal and closest-peer
selection. Candidate selection combines the routing table with peer profiles to
avoid repeatedly choosing poor or unreachable peers.

## Validation before storage

Incoming records are never trusted just because they arrived on a connected
session:

1. Parse with bounded length fields and strict trailing-byte rules.
2. Verify the signed envelope, identity, signature and freshness window.
3. Validate transport address format, capabilities and expiry.
4. Admit the record into the bounded store under its key.
5. Associate observed IP information only as a hint; it does not override the
   signed address without policy checks.

LeaseSet records are additionally checked for lease windows, key binding and
encrypted/meta wrapper validity (M18). Corrupt or expired records are rejected
or pruned, and storage persistence keeps bounded versions.

## Lookups and publication

`ghosts-netdb` models lookup coordination as an explicit state machine:

- At most a bounded number of pending keys and candidate peers.
- Each lookup step produces one action, with 1200 ms response waits and a hard
  lifetime limit.
- Replies must match the current attempt, authenticated source, claimed sender
  and key.
- SearchReply suggestions are independently filtered by local policy.
- Publication tracks one outstanding DeliveryStatus receipt at a time; a receipt
  is an acknowledgment, not proof of network-wide replication.

Live direct lookups send DatabaseLookup messages to connected peers and answer
incoming direct queries from the local store. Publication sends signed
DatabaseStore messages to connected peers when the router advertises its
RouterInfo or a local LeaseSet.

## Trust restrictions and hidden mode

When `trust.enabled=true`, only RouterHashes listed in `trust.routers` may
connect, receive direct I2NP sends, or be selected as tunnel candidates. This
is an explicit policy intended for controlled networks and testing. Changes to
the trust list require a restart. See [configuration](../guide/configuration.md)
for the exact options.

`trust.hidden=true` requires enabled trust. It prevents the router from
advertising and returning its own RouterInfo through publication or lookup
replies, while trusted handshakes still exchange identities so authenticated
neighbors can connect. The behavior is covered by the NTCP2 and SSU2 trust
loopback tests.

## Reseed bootstrap

A new router has an empty NetDb and needs a seed set:

- `.su3` archives are signed and verified with trusted signer certificates;
  unsigned or invalid archives are rejected.
- Local files can be imported for offline/bootstrap testing.
- Online URLs use pure-Rust TLS 1.3 with certificate verification and a
  redirect/retry policy bounded by SSRF rules.
- ZIP extraction rejects traversal paths and decompression bombs.
- TLS 1.2 and any disabled-verification mode fail closed.

Public-network reseed validation remains an external gate because it exercises
third-party servers and real certificate chains.
