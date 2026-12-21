//! Pure-Rust cryptographic building blocks for Ghosts-I2P.
//!
//! # Overview
//!
//! This crate contains the low-level cryptography used by the router and its
//! protocol crates. It performs no I/O and owns no sockets, files or router
//! state: callers pass byte slices and keys in, and get keys, signatures,
//! ciphertexts or shared secrets back.
//!
//! For a newcomer, start with the module that matches the job:
//!
//! * [`symmetric`] — hashing, HMAC/HKDF, SipHash, AES, ChaCha20 and AEAD
//!   helpers.
//! * [`noise`] — the I2P Noise transcript state machine and pinned standard/PQ
//!   protocol initializers.
//! * [`modern`] — OS entropy, X25519, Ed25519 and RedDSA.
//! * [`blinding`] — destination address blinding used by B33 names.
//! * [`ecies_p256`], [`legacy_encryption`], [`legacy_signatures`], [`dsa`],
//!   [`ecdsa`], [`gost`] and [`ml_kem`] — compatibility and post-quantum
//!   algorithms implemented in project Rust code with independent test vectors.
//!
//! For an experienced Rust developer: adapters in [`symmetric`], [`noise`] and
//! [`modern`] wrap reviewed crates recorded in `docs/DEPENDENCIES.md`; the
//! legacy/GOST/ML-KEM modules implement the algorithms directly over locked
//! arithmetic and `sha3` dependencies. Every module documents its byte formats,
//! validation rules, error behavior and constant-time/zeroization caveats.
//!
//! # Policy and security notes
//!
//! No native TLS, C/C++/FFI, assembly backend, hidden fallback or project-authored
//! `unsafe` lives here. Legacy big-integer paths and ML-KEM polynomial
//! arithmetic are **not constant-time**; these residual risks are recorded in
//! the module docs and `docs/PURE_RUST.md`. Do not choose legacy algorithms for
//! new identities.
//!
//! Build API docs locally with `cargo doc -p ghosts-i2p-crypto --no-deps --open`.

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
