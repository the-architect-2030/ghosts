//! RFC 1952 gzip framing over the DEFLATE decoder, plus a stored-block encoder
//! byte-compatible with i2pd's `GzipNoCompression`. One member per call; the
//! fixed and optional header fields are parsed, but FEXTRA/FNAME/FCOMMENT
//! contents are treated as opaque and only length-checked.

use super::{CompressionError, CompressionLevel, deflate, inflate};

const FIXED_HEADER: usize = 10;
const TRAILER: usize = 8;
const FLAG_TEXT: u8 = 0x01;
const FLAG_HCRC: u8 = 0x02;
const FLAG_EXTRA: u8 = 0x04;
const FLAG_NAME: u8 = 0x08;
const FLAG_COMMENT: u8 = 0x10;
const RESERVED_FLAGS: u8 = 0xe0;

fn read_u16(input: &[u8], offset: usize) -> Result<u16, CompressionError> {
    let end = offset.checked_add(2).ok_or(CompressionError::Truncated)?;
    let bytes = input.get(offset..end).ok_or(CompressionError::Truncated)?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_u32(input: &[u8], offset: usize) -> Result<u32, CompressionError> {
    let end = offset.checked_add(4).ok_or(CompressionError::Truncated)?;
    let bytes = input.get(offset..end).ok_or(CompressionError::Truncated)?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// Offset just past the next NUL-terminated header string starting at `offset`.
fn skip_cstring(input: &[u8], offset: usize) -> Result<usize, CompressionError> {
    let tail = input.get(offset..).ok_or(CompressionError::Truncated)?;
    let end = tail
        .iter()
        .position(|&byte| byte == 0)
        .ok_or(CompressionError::Truncated)?;
    Ok(offset + end + 1)
}

/// Decompresses a single gzip member, verifying the CRC32/ISIZE trailer. Trailing
/// bytes after the member (e.g. a concatenated member) are ignored.
pub fn gunzip(input: &[u8], max_output: usize) -> Result<Vec<u8>, CompressionError> {
    if input.len() < FIXED_HEADER + TRAILER {
        return Err(CompressionError::Header);
    }
    if input[0] != 0x1f || input[1] != 0x8b {
        return Err(CompressionError::Header);
    }
    if input[2] != 8 {
        return Err(CompressionError::Unsupported);
    }
    let flags = input[3];
    if flags & RESERVED_FLAGS != 0 {
        return Err(CompressionError::Header);
    }
    let _text = flags & FLAG_TEXT != 0;
    let mut offset = FIXED_HEADER;
    if flags & FLAG_EXTRA != 0 {
        let extra_len = usize::from(read_u16(input, offset)?);
        offset = offset
            .checked_add(2)
            .and_then(|value| value.checked_add(extra_len))
            .ok_or(CompressionError::Truncated)?;
        if offset > input.len() {
            return Err(CompressionError::Truncated);
        }
    }
    if flags & FLAG_NAME != 0 {
        offset = skip_cstring(input, offset)?;
    }
    if flags & FLAG_COMMENT != 0 {
        offset = skip_cstring(input, offset)?;
    }
    if flags & FLAG_HCRC != 0 {
        let expected = read_u16(input, offset)?;
        let actual = (crate::crc32::ieee(&[&input[..offset]]) & 0xffff) as u16;
        if expected != actual {
            return Err(CompressionError::Checksum);
        }
        offset += 2;
    }
    if offset >= input.len() {
        return Err(CompressionError::Truncated);
    }
    let (output, consumed) = inflate::inflate_from(&input[offset..], max_output)?;
    let trailer_start = offset
        .checked_add(consumed)
        .ok_or(CompressionError::Truncated)?;
    let expected_crc = read_u32(input, trailer_start)?;
    let expected_size = read_u32(input, trailer_start + 4)?;
    if crate::crc32::ieee(&[&output]) != expected_crc {
        return Err(CompressionError::Checksum);
    }
    if (output.len() as u32) != expected_size {
        return Err(CompressionError::SizeMismatch);
    }
    Ok(output)
}

/// Encodes `input` as a gzip member using real DEFLATE compression.
///
/// The header follows i2pd's deflator: zero MTIME, XFL derived from the effort and
/// OS 0xff (unknown). The CRC32 and ISIZE trailer are always present. Output is
/// never larger than [`gzip_stored`] for the same input.
pub fn gzip_compress(input: &[u8], level: CompressionLevel) -> Vec<u8> {
    let body = deflate::deflate_compress(input, level);
    let mut output = Vec::with_capacity(FIXED_HEADER + body.len() + TRAILER);
    output.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, level.xfl(), 0xff]);
    output.extend_from_slice(&body);
    output.extend_from_slice(&crate::crc32::ieee(&[input]).to_le_bytes());
    output.extend_from_slice(&(input.len() as u32).to_le_bytes());
    output
}

/// Encodes `input` as gzip using stored DEFLATE blocks. For inputs of at most
/// 65535 bytes this is byte-identical to i2pd's `GzipNoCompression` output
/// (XFL=2, OS=0xff, zero MTIME); larger inputs use additional stored blocks.
pub fn gzip_stored(input: &[u8]) -> Vec<u8> {
    let body = deflate::deflate_stored(input);
    let mut output = Vec::with_capacity(FIXED_HEADER + body.len() + TRAILER);
    output.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x02, 0xff]);
    output.extend_from_slice(&body);
    output.extend_from_slice(&crate::crc32::ieee(&[input]).to_le_bytes());
    output.extend_from_slice(&(input.len() as u32).to_le_bytes());
    output
}
