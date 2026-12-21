//! Destination-side protocol components: ratchets, garlic, streaming and
//! datagrams.
//!
//! # Overview
//!
//! A destination is the application-facing endpoint inside I2P. This crate
//! models its state machines without opening sockets or dispatching implicitly:
//!
//! * [`ratchet`] — ECIES-X25519-AEAD ratchet sessions, tags, key rotation,
//!   handshake flights (including ML-KEM hybrid variants) and termination.
//! * [`garlic`] — garlic messages/cloves that carry destination payloads and
//!   encrypted acknowledgements.
//! * [`streaming`] — reliable in-order stream frames, windows, retransmission,
//!   close/reset and reassembly.
//! * [`datagram`] — raw and versioned datagram payloads, auth labels and
//!   repliable/anonymous delivery.
//! * [`receipts`], [`manager`] — delivery receipts and local destination
//!   lifecycle helpers.
//!
//! For newcomers: [`ratchet`] explains how destination traffic is encrypted,
//! and [`streaming`] explains how application bytes are carried over it. Live
//! client/service wiring lives in `ghosts-i2p-client` and the root daemon. See
//! `docs/i2p/destinations-and-leasesets.md` and
//! `docs/i2p/streaming-and-datagrams.md`.
pub mod datagram;
pub mod garlic;
pub mod manager;
pub mod ratchet;
pub mod receipts;
pub mod streaming;
