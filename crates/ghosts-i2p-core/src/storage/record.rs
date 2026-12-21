use super::StorageError;
use crate::wire::{ByteCursor, ByteWriter};
use std::fmt;

const MAGIC: &[u8; 12] = b"GHOSTS-I2PDB";
const FIELDS_LEN: usize = 8;
const CHECKSUM_LEN: usize = 4;
const VERSION: u16 = 1;
/// Fixed header including corruption-detection checksum, not authentication.
pub const HEADER_LEN: usize = MAGIC.len() + FIELDS_LEN + CHECKSUM_LEN;
/// Hard payload ceiling in addition to caller caps (16 MiB).
pub const MAX_PAYLOAD: usize = 16 * 1024 * 1024;

/// A validated borrowed payload; Debug never includes contents.
pub struct Record<'a> {
    pub kind: u16,
    payload: &'a [u8],
}
impl<'a> Record<'a> {
    pub fn payload(&self) -> &'a [u8] {
        self.payload
    }
}
impl fmt::Debug for Record<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Record")
            .field("kind", &self.kind)
            .field("length", &self.payload.len())
            .finish_non_exhaustive()
    }
}

pub fn encoded_record_len(payload: usize, limit: usize) -> Result<usize, StorageError> {
    if payload > limit.min(MAX_PAYLOAD) {
        return Err(StorageError::Limit);
    }
    HEADER_LEN.checked_add(payload).ok_or(StorageError::Limit)
}

// IEEE CRC32 detects accidental corruption only. Never used as a MAC, signature
// or attacker-resistant hash. Includes version/kind/length plus payload.
fn checksum(parts: &[&[u8]]) -> u32 {
    crate::crc32::ieee(parts)
}

/// Atomically encodes one record into caller-owned storage. Extra output tail
/// is untouched; kind zero is reserved. Failures do not change the buffer.
pub fn encode_record(
    kind: u16,
    payload: &[u8],
    output: &mut [u8],
    limit: usize,
) -> Result<usize, StorageError> {
    let size = encoded_record_len(payload.len(), limit)?;
    if kind == 0 {
        return Err(StorageError::WrongKind);
    }
    if output.len() < size {
        return Err(StorageError::Limit);
    }
    let mut fields = [0; 8];
    let mut writer = ByteWriter::new(&mut fields);
    writer
        .write_u16_be(VERSION)
        .map_err(|_| StorageError::Corrupt)?;
    writer
        .write_u16_be(kind)
        .map_err(|_| StorageError::Corrupt)?;
    writer
        .write_u32_be(payload.len() as u32)
        .map_err(|_| StorageError::Corrupt)?;
    let crc = checksum(&[&fields, payload]);
    output[..MAGIC.len()].copy_from_slice(MAGIC);
    output[MAGIC.len()..MAGIC.len() + FIELDS_LEN].copy_from_slice(&fields);
    output[MAGIC.len() + FIELDS_LEN..HEADER_LEN].copy_from_slice(&crc.to_be_bytes());
    output[HEADER_LEN..size].copy_from_slice(payload);
    Ok(size)
}

/// Validates exact length, version, expected kind and checksum before exposing
/// a payload. Does not authenticate malicious changes; protocol signatures must.
pub fn decode_record(
    input: &[u8],
    expected_kind: u16,
    limit: usize,
) -> Result<Record<'_>, StorageError> {
    if input.len() > HEADER_LEN + limit.min(MAX_PAYLOAD) {
        return Err(StorageError::Limit);
    }
    let mut cursor = ByteCursor::new(input);
    if cursor
        .read_bytes(MAGIC.len())
        .map_err(|_| StorageError::Corrupt)?
        != MAGIC
    {
        return Err(StorageError::Corrupt);
    }
    if cursor.read_u16_be().map_err(|_| StorageError::Corrupt)? != VERSION {
        return Err(StorageError::UnsupportedVersion);
    }
    let kind = cursor.read_u16_be().map_err(|_| StorageError::Corrupt)?;
    if kind == 0 || kind != expected_kind {
        return Err(StorageError::WrongKind);
    }
    let length = usize::try_from(cursor.read_u32_be().map_err(|_| StorageError::Corrupt)?)
        .map_err(|_| StorageError::Limit)?;
    encoded_record_len(length, limit)?;
    let expected_crc = cursor.read_u32_be().map_err(|_| StorageError::Corrupt)?;
    let payload = cursor
        .read_bytes(length)
        .map_err(|_| StorageError::Corrupt)?;
    cursor.finish().map_err(|_| StorageError::Corrupt)?;
    let fields_end = MAGIC.len() + FIELDS_LEN;
    if checksum(&[&input[MAGIC.len()..fields_end], payload]) != expected_crc {
        return Err(StorageError::Corrupt);
    }
    Ok(Record { kind, payload })
}

#[cfg(test)]
mod tests {
    use super::checksum;
    #[test]
    fn ieee_crc32_known_answer_vectors() {
        assert_eq!(checksum(&[b""]), 0);
        assert_eq!(checksum(&[b"123456789"]), 0xcbf4_3926);
        assert_eq!(checksum(&[b"1234", b"56789"]), 0xcbf4_3926);
    }
}
