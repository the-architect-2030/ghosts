//! Symmetric cryptography and AEAD contracts (M09).
//!
//! [`hash`], [`mac`], [`kdf`], [`siphash`], [`aes`] and [`chacha`] adapt reviewed
//! RustCrypto primitives to the shapes I2P uses. [`nonce`] defines the bounded
//! nonce contract shared by AEAD users. None of these functions log or debug-print
//! key material.

pub mod aes;
pub mod chacha;
pub mod hash;
pub mod kdf;
pub mod mac;
pub mod nonce;
pub mod siphash;
