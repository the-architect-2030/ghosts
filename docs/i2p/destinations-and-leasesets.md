# Destinations and LeaseSets

A destination is the addressable endpoint used by client applications. Unlike
a router, a destination can move between routers because senders learn current
inbound tunnel gateways from its LeaseSet rather than from a fixed IP address.

## LeaseSet formats

Ghosts implements modern LeaseSet parsing, verification and construction:

- **LeaseSet2** records bind destination hash, leases (gateway router +
  tunnel id + expiry), encryption keys and signatures.
- **EncryptedLeaseSet2** wraps an encrypted inner LeaseSet with optional
  client authorization modes (no-auth, DH and PSK); Ghosts verifies outer and
  inner structures and supports decryption and builder paths.
- **MetaLeaseSet2** parses and verifies inner metadata and supports routing key
  binding; a builder is not yet exposed.

Lease lifetimes and windows are checked before admission, and DatabaseStore key
binding ensures a record cannot be replayed under a different destination key.
Storage retains bounded versions and survives restart.

## Local destination lifecycle

`LiveNode::create_local_destination` creates an in-memory destination with
Ed25519/X25519 key material and persists it inside the protected router store.
The local LeaseSet builder turns established inbound tunnel leases into a signed
standard LeaseSet2 (up to 16 leases, 300-second lease lifetime). Publication
and withdrawal send signed DatabaseStore messages to selected peers.

The UI and control API expose destination listing, creation, import, publish,
withdraw and removal actions. Destination keys never leave the daemon unless an
explicit export/import action is requested.

## Delivery through tunnels

Destination sessions use ratchet/garlic delivery through outbound and inbound
tunnel leases. `send_via_tunnel` and `send_to_lease` pack I2NP messages for
router or tunnel delivery; received cloves are matched to known local/remote
destinations and delivered to the destination event stream or streaming layer.

Streaming and encrypted destination sessions are tested over live loopback
nodes, including a full handshake through tunnels and data exchange. Public
interoperability with Java I2P/i2pd peers remains a separate external gate.

## Names and addresses

Destinations can be addressed by:

- full destination hashes inside I2NP and control APIs,
- Base32/Base64 encodings where supported by text formats,
- `.i2p` hostnames resolved from the local address book/hosts file, or a
  destination's `.b32.i2p` form where supported.

Blinded and encrypted B33 offline key formats are outside the current modern
scope. The address book does not perform DNS or external lookups.
