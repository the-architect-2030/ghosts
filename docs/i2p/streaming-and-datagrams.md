# Streaming and datagrams

## The problem

I2P delivers bounded messages to destinations, not raw TCP or UDP sockets.
Applications still expect familiar behavior:

- Web browsing or chat needs a reliable, ordered byte stream with connection
  setup, retransmission, flow control and clean close/reset.
- DNS-like or real-time workloads may prefer small best-effort datagrams with
  optional replies and authentication.
- Both must fit inside I2NP size limits, and compressed data must not allow a
  small packet to trigger unbounded allocation.

So I2P needs two destination-level protocols above I2NP and below local client
adapters.

## The I2P solution

### Streaming

The streaming protocol emulates a TCP-like connection over destination
messages:

- SYN/SYN-ACK/ACK establishment,
- sequence numbers, bounded windows, ACK/retransmission and reassembly,
- payload size limits so a stream packet fits I2NP constraints,
- close/reset states and idle/timeout cleanup.

A local client listener (SAM stream, SOCKS, HTTP proxy, TCP forwarder) opens a
stream over a destination session and relays bytes in bounded chunks.

### Datagrams

Datagram protocols provide bounded message delivery without a persistent
connection:

- raw/v1/v2/v3 datagram formats with optional repliable/anonymous semantics,
- authentication labels and size limits,
- shared **Data envelope** carrying ports and a protocol selector; live
  streaming uses protocol 6, datagrams use protocols 17–20, and malformed or
  unknown envelopes fail closed,
- bounded gzip/DEFLATE handling where compression is used.

UDP and SAM-UDP adapters map local datagram flows onto destination datagrams.

## How Ghosts-I2P implements it

- **M08 compression/HTTP/archive safety** provides dependency-free DEFLATE and
  gzip encoding/decoding with explicit output caps, plus bounded HTTP parsing
  and ZIP traversal safety.
- **M39 streaming** implements packet encoding, bounded windows, reassembly,
  retransmission, close/reset and timeout accounting. The live runtime relays
  listener connections into stream SYN/data and back.
- **M40 datagrams** implements bounded Data envelopes, raw/v1/v2/v3 datagram
  codecs, authentication labels and session limits.
- **Live adapters** wire stream and datagram sessions to local listener/client
  handling, control/UI snapshots and persistence where applicable.

## Failure modes and limits

- Out-of-window, duplicate, unknown-selector, oversized, expired or malformed
  stream/datagram packets are rejected.
- Compression output is capped before allocation; a compression bomb or
  corrupted archive cannot expand without limit.
- Stream state is bounded by session/queue/window capacities; a remote peer
  cannot open an unbounded number of connections.
- The live streaming implementation is validated over loopback Ghosts-I2P sessions;
  reference/network congestion calibration with Java I2P/i2pd remains an
  external integration gate.

See [M08](../M08.md), [M39](../M39.md) and [M40](../M40.md). Next:
[Client interfaces](client-interfaces.md).
