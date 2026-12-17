//! Private, versioned storage primitives. The initial filesystem backend is
//! Linux x86_64-only, under a trusted single-user parent; see docs/M05.md for threat
//! model and durability limitations. No implicit i2pd directory discovery.

use std::fmt;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod linux;
mod path;
mod record;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use linux::DataDir;
pub use path::{RecordKey, RelativePath};
pub use record::{
    HEADER_LEN, MAX_PAYLOAD, Record, decode_record, encode_record, encoded_record_len,
};

/// Redacted storage failures. Underlying path-bearing OS messages are not kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageError {
    InvalidPath,
    Limit,
    Corrupt,
    UnsupportedVersion,
    WrongKind,
    InsecurePermissions,
    UnsafeFile,
    Locked,
    AlreadyExists,
    NotGhostsDirectory,
    Io(std::io::ErrorKind),
    /// Rename succeeded but directory sync failed. New data may be visible;
    /// callers must inspect/recover, not assume the old file was retained.
    DurabilityUnknown,
}
impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "storage error: {self:?}")
    }
}
impl std::error::Error for StorageError {}
impl From<std::io::Error> for StorageError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.kind())
    }
}
