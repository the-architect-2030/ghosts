//! Daemon, live-runtime and control components for the Ghosts router.
//!
//! The crate root is split between testable building blocks and explicit live
//! adapters. Modules such as `router`, `geoip`, `nat` and `reseed_tls` provide
//! bounded protocol/policy helpers; `engine`, `live`, `control`, `daemon`,
//! `install` and `main` compose them into the headless daemon. Nothing starts
//! automatically: callers must opt into live networking or daemon startup
//! through explicit CLI/API actions. See `docs/architecture/overview.md`.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod control;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod daemon;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod engine;
pub mod geoip;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod install;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod live;
pub mod nat;
pub mod reseed_tls;
pub mod router;
pub mod ssu2_live;

/// Rust embedding facade for client service lifecycle.
pub mod client {
    pub use ghosts_client::manager;
}
