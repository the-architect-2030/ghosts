//! RFC 1951 DEFLATE decoder. LSB-first bit reader, canonical Huffman decoding and
//! bounded LZ77 back-references. No unsafe, no allocation driven by unvalidated
//! lengths, and every emitted byte is checked against the caller's output cap.

use super::CompressionError;
use std::sync::OnceLock;

const MAX_BITS: usize = 15;
const LIT_LEN_SYMBOLS: usize = 288;
const DIST_SYMBOLS: usize = 32;

/// Canonical code lengths, matching RFC 1951 section 3.2.5.
pub(super) const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
pub(super) const LENGTH_EXTRA: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
pub(super) const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
pub(super) const DIST_EXTRA: [u32; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    buffer: u64,
    bits: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            buffer: 0,
            bits: 0,
        }
    }

    /// Reads `count` (<= 16) bits, least-significant bit first.
    fn take(&mut self, count: u32) -> Result<u32, CompressionError> {
        while self.bits < count {
            let byte = *self.data.get(self.pos).ok_or(CompressionError::Truncated)?;
            self.buffer |= u64::from(byte) << self.bits;
            self.bits += 8;
            self.pos += 1;
        }
        let mask = (1u64 << count) - 1;
        let value = (self.buffer & mask) as u32;
        self.buffer >>= count;
        self.bits -= count;
        Ok(value)
    }

    /// Drops bits up to the next byte boundary.
    fn align_to_byte(&mut self) {
        let drop = self.bits % 8;
        self.buffer >>= drop;
        self.bits -= drop;
    }

    /// Byte index of the next byte after any buffered whole bytes are drained.
    /// Valid only once the stream is byte-aligned.
    fn byte_position(&self) -> usize {
        self.pos - self.bits as usize / 8
    }

    /// Copies `count` raw bytes once byte-aligned, draining buffered bytes first.
    fn copy_bytes(&mut self, output: &mut Vec<u8>, count: usize) -> Result<(), CompressionError> {
        let mut remaining = count;
        while remaining > 0 && self.bits >= 8 {
            output.push((self.buffer & 0xff) as u8);
            self.buffer >>= 8;
            self.bits -= 8;
            remaining -= 1;
        }
        if remaining > 0 {
            let end = self
                .pos
                .checked_add(remaining)
                .ok_or(CompressionError::Truncated)?;
            let chunk = self
                .data
                .get(self.pos..end)
                .ok_or(CompressionError::Truncated)?;
            output.extend_from_slice(chunk);
            self.pos = end;
        }
        Ok(())
    }
}

struct Huffman {
    counts: [u16; MAX_BITS + 1],
    symbols: [u16; LIT_LEN_SYMBOLS],
}

impl Huffman {
    fn build(lengths: &[u8]) -> Result<Self, CompressionError> {
        if lengths.len() > LIT_LEN_SYMBOLS {
            return Err(CompressionError::InvalidHuffman);
        }
        let mut counts = [0u16; MAX_BITS + 1];
        for &len in lengths {
            if usize::from(len) > MAX_BITS {
                return Err(CompressionError::InvalidHuffman);
            }
            counts[usize::from(len)] += 1;
        }
        // Reject over-subscribed trees; incomplete trees are permitted (a single
        // distance code is legitimately incomplete) and simply fail to decode.
        let mut remaining: i32 = 1;
        for &count in counts.iter().take(MAX_BITS + 1).skip(1) {
            remaining <<= 1;
            remaining -= i32::from(count);
            if remaining < 0 {
                return Err(CompressionError::InvalidHuffman);
            }
        }
        let mut offsets = [0u16; MAX_BITS + 2];
        for len in 1..=MAX_BITS {
            offsets[len + 1] = offsets[len] + counts[len];
        }
        let mut symbols = [0u16; LIT_LEN_SYMBOLS];
        for (symbol, &len) in lengths.iter().enumerate() {
            if len != 0 {
                let slot = offsets[usize::from(len)] as usize;
                symbols[slot] = symbol as u16;
                offsets[usize::from(len)] += 1;
            }
        }
        Ok(Self { counts, symbols })
    }

    fn decode(&self, reader: &mut BitReader<'_>) -> Result<u16, CompressionError> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..=MAX_BITS {
            code |= reader.take(1)? as i32;
            let count = i32::from(self.counts[len]);
            if code - count < first {
                let slot = (index + (code - first)) as usize;
                return self
                    .symbols
                    .get(slot)
                    .copied()
                    .ok_or(CompressionError::InvalidCode);
            }
            index += count;
            first += count;
            first <<= 1;
            code <<= 1;
        }
        Err(CompressionError::InvalidCode)
    }
}

fn fixed_tables() -> &'static (Huffman, Huffman) {
    static FIXED: OnceLock<(Huffman, Huffman)> = OnceLock::new();
    FIXED.get_or_init(|| {
        let mut literal = [0u8; LIT_LEN_SYMBOLS];
        for (symbol, len) in literal.iter_mut().enumerate() {
            *len = match symbol {
                0..=143 => 8,
                144..=255 => 9,
                256..=279 => 7,
                _ => 8,
            };
        }
        let distance = [5u8; DIST_SYMBOLS];
        (
            Huffman::build(&literal).expect("fixed literal tree is valid"),
            Huffman::build(&distance).expect("fixed distance tree is valid"),
        )
    })
}

/// Decodes a complete DEFLATE stream, ignoring trailing bytes. See `inflate_from`.
pub fn inflate(input: &[u8], max_output: usize) -> Result<Vec<u8>, CompressionError> {
    Ok(inflate_from(input, max_output)?.0)
}

/// Decodes a DEFLATE stream and reports the byte offset immediately after the
/// final block, so a container can read its trailer.
pub(super) fn inflate_from(
    input: &[u8],
    max_output: usize,
) -> Result<(Vec<u8>, usize), CompressionError> {
    let mut reader = BitReader::new(input);
    // Best-effort cap on the pre-reservation so a huge declared cap cannot itself
    // trigger a large allocation before any output is produced.
    let mut output = Vec::new();
    output
        .try_reserve(max_output.min(64 * 1024))
        .map_err(|_| CompressionError::OutputLimit)?;
    loop {
        let is_final = reader.take(1)? != 0;
        match reader.take(2)? {
            0 => decode_stored(&mut reader, &mut output, max_output)?,
            1 => {
                let (literal, distance) = fixed_tables();
                decode_compressed(&mut reader, &mut output, max_output, literal, distance)?;
            }
            2 => {
                let (literal, distance) = decode_dynamic(&mut reader)?;
                decode_compressed(&mut reader, &mut output, max_output, &literal, &distance)?;
            }
            _ => return Err(CompressionError::InvalidBlock),
        }
        if is_final {
            break;
        }
    }
    reader.align_to_byte();
    Ok((output, reader.byte_position()))
}

fn decode_stored(
    reader: &mut BitReader<'_>,
    output: &mut Vec<u8>,
    max_output: usize,
) -> Result<(), CompressionError> {
    reader.align_to_byte();
    let length = reader.take(16)? as usize;
    let complement = reader.take(16)? as usize;
    if length != (!complement & 0xffff) {
        return Err(CompressionError::InvalidLength);
    }
    if length > max_output.saturating_sub(output.len()) {
        return Err(CompressionError::OutputLimit);
    }
    reader.copy_bytes(output, length)
}

fn decode_compressed(
    reader: &mut BitReader<'_>,
    output: &mut Vec<u8>,
    max_output: usize,
    literal: &Huffman,
    distance: &Huffman,
) -> Result<(), CompressionError> {
    loop {
        match literal.decode(reader)? {
            symbol @ 0..=255 => {
                if output.len() >= max_output {
                    return Err(CompressionError::OutputLimit);
                }
                output.push(symbol as u8);
            }
            256 => return Ok(()),
            symbol @ 257..=285 => {
                let index = usize::from(symbol - 257);
                let length =
                    usize::from(LENGTH_BASE[index]) + reader.take(LENGTH_EXTRA[index])? as usize;
                let distance_symbol = usize::from(distance.decode(reader)?);
                if distance_symbol >= DIST_BASE.len() {
                    return Err(CompressionError::InvalidDistance);
                }
                let back = usize::from(DIST_BASE[distance_symbol])
                    + reader.take(DIST_EXTRA[distance_symbol])? as usize;
                if back > output.len() {
                    return Err(CompressionError::InvalidDistance);
                }
                if length > max_output.saturating_sub(output.len()) {
                    return Err(CompressionError::OutputLimit);
                }
                let start = output.len() - back;
                output.reserve(length);
                // Byte-at-a-time copy handles overlapping (run-length) references.
                for offset in 0..length {
                    let byte = output[start + offset];
                    output.push(byte);
                }
            }
            _ => return Err(CompressionError::InvalidCode),
        }
    }
}

fn decode_dynamic(reader: &mut BitReader<'_>) -> Result<(Huffman, Huffman), CompressionError> {
    const ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let literal_count = reader.take(5)? as usize + 257;
    let distance_count = reader.take(5)? as usize + 1;
    let code_count = reader.take(4)? as usize + 4;
    if literal_count > LIT_LEN_SYMBOLS || distance_count > DIST_SYMBOLS {
        return Err(CompressionError::InvalidHuffman);
    }
    let mut code_lengths = [0u8; 19];
    for &symbol in ORDER.iter().take(code_count) {
        code_lengths[symbol] = reader.take(3)? as u8;
    }
    let code_tree = Huffman::build(&code_lengths)?;
    let total = literal_count + distance_count;
    let mut lengths = [0u8; LIT_LEN_SYMBOLS + DIST_SYMBOLS];
    let mut index = 0;
    while index < total {
        match code_tree.decode(reader)? {
            symbol @ 0..=15 => {
                lengths[index] = symbol as u8;
                index += 1;
            }
            16 => {
                if index == 0 {
                    return Err(CompressionError::InvalidHuffman);
                }
                let previous = lengths[index - 1];
                let repeat = 3 + reader.take(2)? as usize;
                if index + repeat > total {
                    return Err(CompressionError::InvalidHuffman);
                }
                for _ in 0..repeat {
                    lengths[index] = previous;
                    index += 1;
                }
            }
            17 => {
                let repeat = 3 + reader.take(3)? as usize;
                if index + repeat > total {
                    return Err(CompressionError::InvalidHuffman);
                }
                for _ in 0..repeat {
                    lengths[index] = 0;
                    index += 1;
                }
            }
            18 => {
                let repeat = 11 + reader.take(7)? as usize;
                if index + repeat > total {
                    return Err(CompressionError::InvalidHuffman);
                }
                for _ in 0..repeat {
                    lengths[index] = 0;
                    index += 1;
                }
            }
            _ => return Err(CompressionError::InvalidHuffman),
        }
    }
    if lengths[256] == 0 {
        return Err(CompressionError::InvalidHuffman);
    }
    let literal = Huffman::build(&lengths[..literal_count])?;
    let distance = Huffman::build(&lengths[literal_count..total])?;
    Ok((literal, distance))
}
