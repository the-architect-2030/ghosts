//! Strict I2P Base64 and lowercase, unpadded Base32. All operations are bounded,
//! allocation-free, and validate the entire input/capacity before writing.
//! Not secret-key operations: validation and lookup are not constant-time.

use crate::wire::DestinationHash;
use std::fmt;

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-~";
const B32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// Per-operation resource limits, including malformed-input scan work.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Maximum input bytes.
    pub input: usize,
    /// Maximum output bytes, independent of buffer capacity.
    pub output: usize,
}

/// Metadata-only encoding/decoding errors; never contains source bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncodingError {
    /// Checked output-size arithmetic overflow.
    SizeOverflow,
    /// Input exceeds the work limit.
    InputLimit,
    /// Output exceeds its policy limit.
    OutputLimit,
    /// Caller buffer is too small; no bytes were changed.
    OutputTooSmall,
    /// Impossible encoded length or hostname shape.
    InvalidLength,
    /// Incorrect padding shape.
    InvalidPadding,
    /// Invalid alphabet byte at the specified offset.
    InvalidSymbol { offset: usize },
    /// Nonzero unused bits at the specified offset.
    NonCanonical { offset: usize },
}

impl fmt::Display for EncodingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "encoding error: {self:?}")
    }
}
impl std::error::Error for EncodingError {}

/// Padded Base64 size, checked without allocation.
pub fn base64_encoded_len(length: usize) -> Result<usize, EncodingError> {
    (length / 3 + usize::from(!length.is_multiple_of(3)))
        .checked_mul(4)
        .ok_or(EncodingError::SizeOverflow)
}

/// Unpadded Base32 size, checked without overflowing `length * 8`.
pub fn base32_encoded_len(length: usize) -> Result<usize, EncodingError> {
    (length / 5)
        .checked_mul(8)
        .and_then(|whole| whole.checked_add(((length % 5) * 8).div_ceil(5)))
        .ok_or(EncodingError::SizeOverflow)
}

fn capacity(
    input: usize,
    output: usize,
    buffer: usize,
    limits: Limits,
) -> Result<(), EncodingError> {
    if input > limits.input {
        return Err(EncodingError::InputLimit);
    }
    if output > limits.output {
        return Err(EncodingError::OutputLimit);
    }
    if output > buffer {
        return Err(EncodingError::OutputTooSmall);
    }
    Ok(())
}

fn encode(
    input: &[u8],
    output: &mut [u8],
    width: u32,
    alphabet: &[u8],
    size: usize,
    limits: Limits,
) -> Result<usize, EncodingError> {
    capacity(input.len(), size, output.len(), limits)?;
    let mut accumulator = 0u16;
    let mut bits = 0;
    let mut written = 0;
    for byte in input {
        accumulator = (accumulator << 8) | u16::from(*byte);
        bits += 8;
        while bits >= width {
            bits -= width;
            // Both indices are bounded by validated output size and symbol width.
            output[written] = alphabet[usize::from((accumulator >> bits) & ((1 << width) - 1))];
            written += 1;
        }
        accumulator &= (1 << bits) - 1;
    }
    if bits != 0 {
        output[written] = alphabet[usize::from(accumulator << (width - bits))];
        written += 1;
    }
    output[written..size].fill(b'=');
    Ok(size)
}

/// Writes canonical I2P Base64, including required padding. Failure is atomic.
pub fn base64_encode(
    input: &[u8],
    output: &mut [u8],
    limits: Limits,
) -> Result<usize, EncodingError> {
    if input.len() > limits.input {
        return Err(EncodingError::InputLimit);
    }
    encode(
        input,
        output,
        6,
        B64,
        base64_encoded_len(input.len())?,
        limits,
    )
}

/// Writes canonical lowercase unpadded Base32. Failure is atomic.
pub fn base32_encode(
    input: &[u8],
    output: &mut [u8],
    limits: Limits,
) -> Result<usize, EncodingError> {
    if input.len() > limits.input {
        return Err(EncodingError::InputLimit);
    }
    encode(
        input,
        output,
        5,
        B32,
        base32_encoded_len(input.len())?,
        limits,
    )
}

fn symbol(byte: u8, alphabet: &[u8]) -> Option<u16> {
    alphabet
        .iter()
        .position(|entry| *entry == byte)
        .map(|index| index as u16)
}

fn validated_size(
    input: &[u8],
    width: u32,
    alphabet: &[u8],
    limits: Limits,
) -> Result<(usize, usize), EncodingError> {
    if input.len() > limits.input {
        return Err(EncodingError::InputLimit);
    }
    let (data_length, size) = if width == 6 {
        if !input.len().is_multiple_of(4) {
            return Err(EncodingError::InvalidLength);
        }
        let padding = input.iter().rev().take_while(|byte| **byte == b'=').count();
        if padding > 2 {
            return Err(EncodingError::InvalidPadding);
        }
        let size = (input.len() / 4)
            .checked_mul(3)
            .and_then(|length| length.checked_sub(padding))
            .ok_or(EncodingError::InvalidPadding)?;
        (input.len() - padding, size)
    } else {
        if !matches!(input.len() % 8, 0 | 2 | 4 | 5 | 7) {
            return Err(EncodingError::InvalidLength);
        }
        let size = (input.len() / 8)
            .checked_mul(5)
            .and_then(|whole| whole.checked_add((input.len() % 8) * 5 / 8))
            .ok_or(EncodingError::SizeOverflow)?;
        (input.len(), size)
    };
    for (offset, byte) in input[..data_length].iter().enumerate() {
        if *byte == b'=' {
            return Err(EncodingError::InvalidPadding);
        }
        if symbol(*byte, alphabet).is_none() {
            return Err(EncodingError::InvalidSymbol { offset });
        }
    }
    // Only a final partial symbol can have unused bits. Multiplication uses the
    // remainder, never an untrusted full length that could overflow.
    let tail_bits = ((data_length % 8) * width as usize) % 8;
    if tail_bits != 0 {
        let offset = data_length - 1;
        if symbol(input[offset], alphabet).ok_or(EncodingError::InvalidSymbol { offset })?
            & ((1 << tail_bits) - 1)
            != 0
        {
            return Err(EncodingError::NonCanonical { offset });
        }
    }
    if size > limits.output {
        return Err(EncodingError::OutputLimit);
    }
    Ok((data_length, size))
}

fn decode(
    input: &[u8],
    output: &mut [u8],
    width: u32,
    alphabet: &[u8],
    limits: Limits,
) -> Result<usize, EncodingError> {
    let (data_length, size) = validated_size(input, width, alphabet, limits)?;
    capacity(input.len(), size, output.len(), limits)?;
    let mut accumulator = 0u16;
    let mut bits = 0;
    let mut written = 0;
    for byte in &input[..data_length] {
        // Already validated; immutable input cannot change between the passes.
        accumulator = (accumulator << width) | symbol(*byte, alphabet).unwrap_or(0);
        bits += width;
        if bits >= 8 {
            bits -= 8;
            output[written] = (accumulator >> bits) as u8;
            written += 1;
        }
        accumulator &= (1 << bits) - 1;
    }
    Ok(size)
}

/// Validates canonical padded I2P Base64 and reports exact decoded size.
pub fn base64_decoded_len(input: &[u8], limits: Limits) -> Result<usize, EncodingError> {
    validated_size(input, 6, B64, limits).map(|(_, size)| size)
}

/// Decodes strict I2P Base64, with no partial output on any error.
pub fn base64_decode(
    input: &[u8],
    output: &mut [u8],
    limits: Limits,
) -> Result<usize, EncodingError> {
    decode(input, output, 6, B64, limits)
}

/// Validates canonical lowercase unpadded Base32 and reports exact decoded size.
pub fn base32_decoded_len(input: &[u8], limits: Limits) -> Result<usize, EncodingError> {
    validated_size(input, 5, B32, limits).map(|(_, size)| size)
}

/// Decodes lowercase unpadded Base32, rejecting impossible lengths/tail bits.
pub fn base32_decode(
    input: &[u8],
    output: &mut [u8],
    limits: Limits,
) -> Result<usize, EncodingError> {
    decode(input, output, 5, B32, limits)
}

/// Writes a classic 60-byte `.b32.i2p` destination hostname, not a blinded B33 name.
pub fn format_destination(
    hash: &DestinationHash,
    output: &mut [u8],
    limits: Limits,
) -> Result<usize, EncodingError> {
    capacity(32, 60, output.len(), limits)?;
    base32_encode(
        hash.as_bytes(),
        &mut output[..52],
        Limits {
            input: 32,
            output: 52,
        },
    )?;
    output[52..60].copy_from_slice(b".b32.i2p");
    Ok(60)
}

/// Parses only a canonical classic lowercase `.b32.i2p` hostname, bounded to 60 bytes.
pub fn parse_destination(input: &[u8]) -> Result<DestinationHash, EncodingError> {
    if input.len() != 60 || !input.ends_with(b".b32.i2p") {
        return Err(EncodingError::InvalidLength);
    }
    let mut bytes = [0; 32];
    base32_decode(
        &input[..52],
        &mut bytes,
        Limits {
            input: 52,
            output: 32,
        },
    )?;
    Ok(DestinationHash::from_bytes(bytes))
}
