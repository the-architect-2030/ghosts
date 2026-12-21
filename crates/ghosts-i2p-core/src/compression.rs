//! Bounded, dependency-free DEFLATE/gzip encoding and decoding plus ZIP
//! central-directory safety. Parsing only: no TLS, sockets, signatures, redirects or extraction
//! side effects. Every decoder takes an explicit output cap and rejects corrupt,
//! truncated and decompression-bomb inputs. See `docs/M08.md`.

use std::fmt;

mod deflate;
mod gzip;
mod inflate;
mod zip;

pub use deflate::{CompressionLevel, deflate_compress, deflate_stored};
pub use gzip::{gunzip, gzip_compress, gzip_stored};
pub use inflate::inflate;
pub use zip::{
    ArchiveError, ZipEntry, ZipLimits, extract_entry, is_safe_archive_name, list_entries,
};

/// Canonical DEFLATE/gzip failures. Variants carry no offsets, names or payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressionError {
    /// Input ended before the stream did.
    Truncated,
    /// Block type 3, or a malformed stream structure.
    InvalidBlock,
    /// Over-subscribed/canonical Huffman description.
    InvalidHuffman,
    /// A bit pattern that no code in the active tree matches, or a reserved code.
    InvalidCode,
    /// Stored-block LEN/NLEN complement mismatch.
    InvalidLength,
    /// Back-reference farther back than the produced output.
    InvalidDistance,
    /// Decoded output would exceed the caller's cap.
    OutputLimit,
    /// gzip magic/method/reserved-flag failure.
    Header,
    /// A gzip feature this build does not implement (non-DEFLATE method).
    Unsupported,
    /// gzip CRC32 trailer mismatch.
    Checksum,
    /// gzip ISIZE trailer mismatch.
    SizeMismatch,
}
impl fmt::Display for CompressionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "compression error: {self:?}")
    }
}
impl std::error::Error for CompressionError {}
