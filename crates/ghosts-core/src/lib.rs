//! Foundational types for the ghosts I2P router rewrite.
//!
//! Bounded wire primitives and encodings, injectable time engines, offline
//! configuration parsing, private Linux x86_64 storage, resource/telemetry APIs,
//! a cooperative runtime kernel with a `mio`-backed I/O reactor, and
//! dependency-free compression/HTTP/ZIP safety. Cryptography lives in
//! `ghosts-crypto` and protocol objects in `ghosts-protocol`. No TLS and no
//! working router.

mod crc32;

pub mod compression;
pub mod config;
pub mod encoding;
pub mod family;
pub mod http;
pub mod i18n;
pub mod limits;
pub mod runtime;
pub mod storage;
pub mod telemetry;
pub mod time;
pub mod wire;
