//! Tunnel building, layered encryption, pools and transit forwarding.
//!
//! # Overview
//!
//! I2P tunnels are unidirectional paths through several routers. A message is
//! wrapped in layers of encryption so each hop can remove one layer and learn
//! only the next hop, not the full path. This crate implements the tunnel
//! layers without sockets:
//!
//! * [`crypto`] — AES tunnel layers, IV handling and cell transforms.
//! * [`build`] — short tunnel-build request/reply encoding and layered build.
//! * [`config`] and [`pool`] — exploratory/per-destination pools, rotation,
//!   length/quantity and latency policy.
//! * [`data`] — fixed-size tunnel data message transforms and validation.
//! * [`transit`] — participant forwarding, credits, replay and expiry.
//!
//! For newcomers: start with [`crypto`] to see how a cell is wrapped, then
//! [`build`] and [`pool`] for how tunnels are created and maintained. Live
//! network glue lives in the root daemon crate; see `docs/i2p/tunnels.md`.
pub mod build;
pub mod config;
pub mod crypto;
pub mod data;
pub mod pool;
pub mod transit;

/// No peer, route or key material in diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Route,
    Key,
    Entropy,
    Time,
    Length,
    Authentication,
    Unsupported,
    Rejected,
    Reply,
    Checksum,
    Capacity,
    Replay,
    Conflict,
    Message,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "tunnel: {self:?}")
    }
}
impl std::error::Error for Error {}
