//! Offline tunnel building and fixed-size data transforms.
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
