//! Reviewed cryptographic adapters for the ghosts I2P router rewrite.
//!
//! M09 supplies symmetric building blocks ([`symmetric`]) and the I2P Noise
//! transcript ([`noise`]); M10 supplies modern key agreement and signatures
//! ([`modern`]). Every primitive wraps a reviewed Rust implementation recorded in
//! `docs/DEPENDENCIES.md`; this crate adds protocol adapters, nonce/AAD contracts
//! and known-answer tests, not new low-level cryptosystems.
//!
//! No I/O, TLS, live-network behavior or foreign-library backend lives here. The
//! adapters are deliberately small: they fix key/nonce/tag/AAD shapes and reject
//! misuse, leaving protocol composition to later modules.

pub mod blinding;
pub mod dsa;
pub mod ecdsa;
pub mod ecies_p256;
pub mod gost;
pub mod legacy_encryption;
pub mod legacy_signatures;
pub mod ml_kem;
pub mod modern;
pub mod noise;
pub mod symmetric;
