//! Bounded ZIP central-directory parsing and safe single-entry extraction.
//! Names that could escape a root, encrypted entries, ZIP64/multi-disk archives
//! and unsupported methods are rejected. Signature/authenticity trust is M25:
//! this module only guarantees structural safety and checksum integrity.

use super::{CompressionError, inflate};
use std::fmt;

const EOCD_SIG: u32 = 0x0605_4b50;
const CENTRAL_SIG: u32 = 0x0201_4b50;
const LOCAL_SIG: u32 = 0x0403_4b50;
const EOCD_MIN: usize = 22;
const CENTRAL_MIN: usize = 46;
const LOCAL_MIN: usize = 30;
const MAX_COMMENT: usize = 0xffff;
const FLAG_ENCRYPTED: u16 = 0x0001;
const METHOD_STORED: u16 = 0;
const METHOD_DEFLATE: u16 = 8;

/// Caller-selected limits, in addition to hard bounds underflow-checked below.
#[derive(Debug, Clone, Copy)]
pub struct ZipLimits {
    pub max_entries: usize,
    pub max_name_len: usize,
    pub max_output: usize,
}
impl Default for ZipLimits {
    fn default() -> Self {
        Self {
            max_entries: 4096,
            max_name_len: 1024,
            max_output: 64 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveError {
    Truncated,
    NotArchive,
    MultiDisk,
    Zip64Unsupported,
    EntryLimit,
    Malformed,
    UnsafeName,
    Encrypted,
    UnsupportedMethod,
    OutputLimit,
    Checksum,
    SizeMismatch,
    Compression(CompressionError),
    /// The requested entry is a directory marker, not an extractable file.
    NotAFile,
}
impl fmt::Display for ArchiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "archive error: {self:?}")
    }
}
impl std::error::Error for ArchiveError {}
impl From<CompressionError> for ArchiveError {
    fn from(error: CompressionError) -> Self {
        Self::Compression(error)
    }
}

/// Validated central-directory metadata. Contents are never stored here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipEntry {
    pub name: String,
    pub method: u16,
    pub flags: u16,
    pub crc32: u32,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub local_offset: u64,
}
impl ZipEntry {
    /// Directory markers use a trailing slash and hold no file data.
    pub fn is_directory(&self) -> bool {
        self.name.ends_with('/')
    }
}

fn read_u16(input: &[u8], offset: usize) -> Result<u16, ArchiveError> {
    let end = offset.checked_add(2).ok_or(ArchiveError::Truncated)?;
    let bytes = input.get(offset..end).ok_or(ArchiveError::Truncated)?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_u32(input: &[u8], offset: usize) -> Result<u32, ArchiveError> {
    let end = offset.checked_add(4).ok_or(ArchiveError::Truncated)?;
    let bytes = input.get(offset..end).ok_or(ArchiveError::Truncated)?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// Rejects absolute paths, drive letters, backslashes, control bytes and any
/// `.`/`..`/empty path component, so a name can never escape an extraction root.
pub fn is_safe_archive_name(name: &str, max_len: usize) -> bool {
    if name.is_empty() || name.len() > max_len {
        return false;
    }
    if name.starts_with('/') || name.contains('\\') || name.contains('\0') {
        return false;
    }
    if name.chars().any(char::is_control) {
        return false;
    }
    let bytes = name.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' {
        return false;
    }
    let trimmed = name.strip_suffix('/').unwrap_or(name);
    if trimmed.is_empty() {
        return false;
    }
    trimmed
        .split('/')
        .all(|part| !part.is_empty() && part != "." && part != "..")
}

fn find_eocd(input: &[u8]) -> Option<usize> {
    if input.len() < EOCD_MIN {
        return None;
    }
    let start = input.len().saturating_sub(EOCD_MIN + MAX_COMMENT);
    (start..=input.len() - EOCD_MIN)
        .rev()
        .find(|&offset| input.get(offset..offset + 4) == Some(&EOCD_SIG.to_le_bytes()))
}

/// Parses and validates the central directory. No entry payload is decoded here.
pub fn list_entries(input: &[u8], limits: &ZipLimits) -> Result<Vec<ZipEntry>, ArchiveError> {
    let eocd = find_eocd(input).ok_or(ArchiveError::NotArchive)?;
    let disk = read_u16(input, eocd + 4)?;
    let directory_disk = read_u16(input, eocd + 6)?;
    let disk_entries = read_u16(input, eocd + 8)?;
    let total_entries = read_u16(input, eocd + 10)?;
    let directory_size = read_u32(input, eocd + 12)?;
    let directory_offset = read_u32(input, eocd + 16)?;
    if disk != 0 || directory_disk != 0 || disk_entries != total_entries {
        return Err(ArchiveError::MultiDisk);
    }
    if total_entries == 0xffff || directory_size == 0xffff_ffff || directory_offset == 0xffff_ffff {
        return Err(ArchiveError::Zip64Unsupported);
    }
    let count = usize::from(total_entries);
    if count > limits.max_entries {
        return Err(ArchiveError::EntryLimit);
    }
    let start = directory_offset as usize;
    let end = start
        .checked_add(directory_size as usize)
        .ok_or(ArchiveError::Malformed)?;
    if end > input.len() {
        return Err(ArchiveError::Truncated);
    }
    let mut entries = Vec::new();
    entries
        .try_reserve(count)
        .map_err(|_| ArchiveError::EntryLimit)?;
    let mut cursor = start;
    for _ in 0..count {
        if read_u32(input, cursor)? != CENTRAL_SIG {
            return Err(ArchiveError::Malformed);
        }
        let flags = read_u16(input, cursor + 8)?;
        let method = read_u16(input, cursor + 10)?;
        let crc32 = read_u32(input, cursor + 16)?;
        let compressed_size = read_u32(input, cursor + 20)?;
        let uncompressed_size = read_u32(input, cursor + 24)?;
        let name_len = usize::from(read_u16(input, cursor + 28)?);
        let extra_len = usize::from(read_u16(input, cursor + 30)?);
        let comment_len = usize::from(read_u16(input, cursor + 32)?);
        let local_offset = read_u32(input, cursor + 42)?;
        if compressed_size == 0xffff_ffff
            || uncompressed_size == 0xffff_ffff
            || local_offset == 0xffff_ffff
        {
            return Err(ArchiveError::Zip64Unsupported);
        }
        let name_start = cursor + CENTRAL_MIN;
        let name_end = name_start
            .checked_add(name_len)
            .ok_or(ArchiveError::Malformed)?;
        let name_bytes = input
            .get(name_start..name_end)
            .ok_or(ArchiveError::Truncated)?;
        let name = std::str::from_utf8(name_bytes).map_err(|_| ArchiveError::UnsafeName)?;
        if !is_safe_archive_name(name, limits.max_name_len) {
            return Err(ArchiveError::UnsafeName);
        }
        if flags & FLAG_ENCRYPTED != 0 {
            return Err(ArchiveError::Encrypted);
        }
        if method != METHOD_STORED && method != METHOD_DEFLATE {
            return Err(ArchiveError::UnsupportedMethod);
        }
        entries.push(ZipEntry {
            name: name.to_owned(),
            method,
            flags,
            crc32,
            compressed_size: u64::from(compressed_size),
            uncompressed_size: u64::from(uncompressed_size),
            local_offset: u64::from(local_offset),
        });
        cursor = name_end
            .checked_add(extra_len)
            .and_then(|value| value.checked_add(comment_len))
            .ok_or(ArchiveError::Malformed)?;
        if cursor > end {
            return Err(ArchiveError::Malformed);
        }
    }
    Ok(entries)
}

/// Extracts a single `entry` produced by `list_entries`, bounded by `max_output`
/// and the entry's declared size, and verifies its CRC32.
pub fn extract_entry(
    input: &[u8],
    entry: &ZipEntry,
    max_output: usize,
) -> Result<Vec<u8>, ArchiveError> {
    if entry.is_directory() {
        return Err(ArchiveError::NotAFile);
    }
    let offset = entry.local_offset as usize;
    if read_u32(input, offset)? != LOCAL_SIG {
        return Err(ArchiveError::Malformed);
    }
    let local_flags = read_u16(input, offset + 6)?;
    let local_method = read_u16(input, offset + 8)?;
    let name_len = usize::from(read_u16(input, offset + 26)?);
    let extra_len = usize::from(read_u16(input, offset + 28)?);
    if local_method != entry.method || local_flags & FLAG_ENCRYPTED != 0 {
        return Err(ArchiveError::Malformed);
    }
    let name_start = offset + LOCAL_MIN;
    let name_end = name_start
        .checked_add(name_len)
        .ok_or(ArchiveError::Malformed)?;
    let local_name = input
        .get(name_start..name_end)
        .ok_or(ArchiveError::Truncated)?;
    if std::str::from_utf8(local_name).ok() != Some(entry.name.as_str()) {
        return Err(ArchiveError::Malformed);
    }
    let data_start = name_end
        .checked_add(extra_len)
        .ok_or(ArchiveError::Malformed)?;
    let data_end = data_start
        .checked_add(entry.compressed_size as usize)
        .ok_or(ArchiveError::Truncated)?;
    let data = input
        .get(data_start..data_end)
        .ok_or(ArchiveError::Truncated)?;
    let declared = usize::try_from(entry.uncompressed_size).unwrap_or(usize::MAX);
    let cap = max_output.min(declared);
    let output = match entry.method {
        METHOD_STORED => {
            if entry.compressed_size != entry.uncompressed_size {
                return Err(ArchiveError::SizeMismatch);
            }
            if data.len() > max_output {
                return Err(ArchiveError::OutputLimit);
            }
            data.to_vec()
        }
        METHOD_DEFLATE => inflate(data, cap)?,
        _ => return Err(ArchiveError::UnsupportedMethod),
    };
    if output.len() as u64 != entry.uncompressed_size {
        return Err(ArchiveError::SizeMismatch);
    }
    if crate::crc32::ieee(&[&output]) != entry.crc32 {
        return Err(ArchiveError::Checksum);
    }
    Ok(output)
}
