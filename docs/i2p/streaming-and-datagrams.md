# Streaming and datagrams

I2P destinations carry two common client transports above I2NP: a reliable
streaming protocol and best-effort datagrams.

## Streaming

The streaming protocol provides TCP-like behavior over I2P messages:

- SYN/SYN-ACK/ACK connection establishment,
- packets with sequence numbers, bounded windows and retransmission,
- connection close/reset and timeout handling,
- payload size limits and flow control,
- reassembly and replay rejection.

Ghosts implements the packet codec, bounded window/reassembly/retransmission
state machine and close/reset paths in `ghosts-destination`. Live local
listeners (SAM, SOCKS, HTTP proxy, TCP forwarders) ride on established
destination sessions. Stream tick maintenance advances retries while the daemon
event loop runs.

## Datagrams and the Data envelope

Datagram protocols exchange bounded best-effort messages without a stream
handshake. Ghosts supports:

- raw/v1/v2/v3 datagram codecs with authentication labels,
- repliable and anonymous forms,
- the shared Data envelope (gzip-compressed or raw) with port byte order and
  protocol selector handling,
- size caps and unknown-selector rejection,
- SAM v3 UDP and UDP forwarder adapters.

M08 supplies bounded pure-Rust DEFLATE/gzip and ZIP handling. Packet-fit and
short-message budgets are enforced so compression cannot turn a small I2NP
body into an unbounded allocation.

## Limits and failure behavior

Both layers reject malformed lengths, expired timestamps, unknown protocol
selectors and out-of-window packets. State tables are bounded by session,
peer and queue limits. No traffic is sent automatically to a public network in
ordinary tests; loopback tests use two or three live nodes and deterministic
timeouts.
