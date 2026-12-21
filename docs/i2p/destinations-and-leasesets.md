# Destinations and LeaseSets

## The problem

Applications need a stable address, but a destination can move between routers,
restart, or use different inbound tunnels over time. A fixed IP address would
reintroduce the location leak I2P is trying to remove. Meanwhile, senders must
find current inbound tunnel gateways without a central directory trusting
unsigned claims.

There are also richer privacy requirements:

- A destination may publish encrypted metadata so only authorized clients can
  read its leases.
- A destination may advertise metadata that points to other destinations.
- Records must be validated against replay, wrong keys and expired leases.

## The I2P solution

### Destinations and leases

A destination is a cryptographic identity with its own key material and hash.
To receive messages, it builds inbound tunnels and publishes a **LeaseSet**
signed by the destination key. Each lease contains:

- the router hash of the inbound tunnel gateway,
- the gateway's tunnel ID,
- an expiration time.

A sender looks up the destination hash in the NetDb, validates the LeaseSet, and
sends a garlic message to one of the advertised inbound tunnel gateways. The
gateway cannot see the destination's final identity if the message is layered
through tunnels and encrypted for the destination session.

### LeaseSet variants

- **LeaseSet2** carries modern leases, encryption keys and signature metadata.
- **EncryptedLeaseSet2** has an outer signed envelope and an encrypted inner
  LeaseSet with optional client authorization (no-auth, DH or PSK).
- **MetaLeaseSet2** carries metadata and references to other destinations;
  Ghosts-I2P verifies the inner structure and DatabaseStore key binding.

### Names

People prefer names to hashes. I2P uses an address book of `.i2p` names, Base32
destination addresses and local host mappings. Names are a local trust and
configuration concern; Ghosts-I2P does not silently resolve names through DNS.

## How Ghosts-I2P implements it

- **M13 blinding/RedDSA/Elligator** supports destination address blinding and
  b33 encoding, with offline B33 keys out of scope.
- **M18 LeaseSet formats** parses and verifies standard/encrypted/meta records,
  checks lease windows and DatabaseStore key binding, supports encrypted LeaseSet
  builders and client-authorization decryption.
- **M38 local destination lifecycle** creates destinations, persists private
  keys in the protected `destinations` record, builds signed LeaseSet2 records
  from established inbound tunnel leases (up to 16 leases, 300 s lifetime),
  publishes them to closest stored floodfills via outbound tunnels (direct-peer
  fallback, 120 s periodic refresh), supports encrypted LeaseSet2 (store type 5)
  with no-auth/DH/PSK client authorization and `leaseSetPrivKey` remote
  decryption, withdraws them via DatabaseStore with newer publication
  timestamps, applies inbound/outbound nicknames, and exposes destination
  actions in the control API and UI. M57 adds isolated per-destination
  inbound/outbound tunnel pools with configured hop/quantity variance,
  build-RTT latency filters and closeIdleTime/newDestOnResume identity/service
  rebuild. b33 hostname resolution remains future M65 work.
- **M41 address book** resolves local `.i2p` hosts, literals and bounded
  subscriptions, persists entries when enabled, and leaves blinded/B33 names
  out of scope.
- **Live destination delivery** maps received cloves to local/remote
  destinations, stores remote LeaseSet metadata, and feeds garlic/ratchet
  sessions and streaming/datagram endpoints.

## Failure modes and limits

- A LeaseSet with expired leases, invalid signature, wrong destination hash or
  mismatched key is rejected before admission or use.
- An encrypted LeaseSet without the right client authorization cannot be
  decrypted into a usable lease set.
- Local destination keys never leave the daemon through status/log/control
  snapshots; import/export is an explicit operator action.
- Local names are only as trustworthy as the local hosts/address-book file;
  unknown `.i2p` names fail rather than triggering an external DNS lookup.

See [M13](../M13.md), [M18](../M18.md), [M38](../M38.md) and
[M41](../M41.md). Next: [Streaming and datagrams](streaming-and-datagrams.md).
