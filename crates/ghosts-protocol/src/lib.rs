//! I2P protocol wire objects.
//!
//! This crate holds the serialized I2P objects that sit above the raw wire
//! primitives in `ghosts-core` and the cryptographic adapters in `ghosts-crypto`.
//! It is deliberately parsing/serialization first: containers, exact sizes and
//! hashes are reconstructed from independently expected bytes, and cryptographic
//! operations are delegated to `ghosts-crypto`.
//!
//! M16 ([`identity`]) covers the identity/certificate container. Signing types
//! whose verifier provider is not yet approved (DSA, ECDSA, RSA, GOST, RedDSA,
//! Ed25519ph) parse and serialize faithfully but return an explicit
//! [`identity::IdentityError::UnsupportedSigningKeyType`] instead of a silent
//! `false`; see `docs/DEPENDENCIES.md` and `docs/M16.md`.

pub mod i2np;
pub mod identity;
pub mod lease_set;
mod mapping;
pub mod router_info;
