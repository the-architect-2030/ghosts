//! I2P protocol wire objects.
//!
//! # Overview
//!
//! This crate sits above the raw byte primitives in `ghosts-i2p-core` and the
//! cryptography in `ghosts-i2p-crypto`. It parses, validates, builds and hashes the
//! structured objects that I2P peers exchange:
//!
//! * [`identity`] — router/destination identities, certificates, signing and
//!   crypto key types, modern/hybrid private-key records, legacy compatibility
//!   key records and offline signing material.
//! * [`router_info`] — signed router descriptors, transport addresses and keys.
//! * [`lease_set`] — standard, encrypted and meta LeaseSet records.
//! * [`i2np`] — I2NP message framing and payloads.
//!
//! The crate is deliberately parsing/serialization first: containers, exact
//! sizes and hashes are checked against independently expected bytes, and
//! cryptographic operations are delegated to `ghosts-i2p-crypto`.
//!
//! # Verification behavior
//!
//! [`identity::IdentityEx::verify`] dispatches every implemented signing type
//! (DSA-SHA1, ECDSA, RSA compatibility types, Ed25519/ph, RedDSA and GOST) to
//! its pure-Rust verifier. Unknown signing types preserve their wire value but
//! fail closed with [`identity::IdentityError::UnsupportedSigningKeyType`]
//! instead of silently returning `false`.
//!
//! Build API docs locally with `cargo doc -p ghosts-i2p-protocol --no-deps --open`.

pub mod i2np;
pub mod identity;
pub mod lease_set;
mod mapping;
pub mod router_info;
