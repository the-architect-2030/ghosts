//! Bounded transport sessions and NTCP2/SSU2 wire protocols.
//!
//! # Overview
//!
//! I2P routers talk directly over TCP with NTCP2 and over UDP with SSU2. This
//! crate keeps the handshake and reliable-data state machines independent of
//! sockets so they can be tested with scripted bytes and virtual clocks.
//!
//! * [`ntcp2`] — XK handshake (standard X25519 and ML-KEM hybrid versions
//!   3/4/5), framing, replay cache and data-phase state.
//! * [`ssu2`] — packet protection, X25519 token/retry/created/confirmed
//!   handshake (plus ML-KEM hybrid versions 3/4), reliable data, ACK/window/
//!   fragmentation and NAT relay/PeerTest messages.
//! * [`manager`] — policy, budgets and session supervision across transports.
//!
//! For newcomers: read [`ntcp2`] or [`ssu2`] first to see how a connection is
//! authenticated and keys are derived, then the transport's data modules.
//! Live socket adapters compose these state machines
//! in the root daemon crate. See `docs/i2p/transports.md` for the protocol
//! background.
pub mod manager;
pub mod ntcp2;
pub mod ssu2;
