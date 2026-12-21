//! Foundational, I/O-light types for the Ghosts-I2P router.
//!
//! # Overview
//!
//! This crate provides the shared foundation used by every protocol crate:
//! bounded byte cursors and endian codecs ([`wire`]), I2P Base64/Base32 text
//! encodings ([`encoding`]), injectable wall/monotonic clocks and timestamp
//! checks ([`time`]), fail-closed INI/CLI configuration ([`config`]), private
//! Linux record storage ([`storage`]), bounded logging/metrics/budgets
//! ([`telemetry`], [`limits`]), a cooperative task kernel with a `mio`-backed
//! reactor ([`runtime`]), and dependency-free compression/HTTP/ZIP safety
//! ([`compression`], [`http`]). Small support modules cover family claims,
//! translation helpers and CRC32.
//!
//! For newcomers: start with [`wire`] to understand how untrusted byte slices
//! are parsed safely, then read the module of the layer you want to trace.
//! Cryptography lives in `ghosts-i2p-crypto`; protocol objects live in
//! `ghosts-i2p-protocol`. This crate contains no TLS and no running router.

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
