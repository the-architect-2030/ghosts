//! Offline daemon components. No automatic startup or networking.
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
