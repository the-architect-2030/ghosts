//! Daemon, live-runtime and control components for the Ghosts-I2P router.
//!
//! The crate root is split between testable building blocks and explicit live
//! adapters. Modules such as `router`, `geoip`, `nat` and `reseed_tls` provide
//! bounded protocol/policy helpers; `engine`, `live`, `control`, `daemon`,
//! `install` and `main` compose them into the headless daemon. Nothing starts
//! automatically: callers must opt into live networking or daemon startup
//! through explicit CLI/API actions. See `docs/architecture/overview.md`.
#[cfg(target_os = "linux")]
pub mod control;
#[cfg(target_os = "linux")]
pub mod daemon;
#[cfg(target_os = "linux")]
pub mod engine;
pub mod geoip;
#[cfg(target_os = "linux")]
pub mod install;
#[cfg(target_os = "linux")]
pub mod live;
pub mod nat;
pub mod reseed_tls;
pub mod router;
pub mod ssu2_live;

/// Rust embedding facade for client service lifecycle.
pub mod client {
    pub use ghosts_i2p_client::manager;
}
