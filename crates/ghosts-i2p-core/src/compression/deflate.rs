//! DEFLATE encoders: a stored-block encoder byte-compatible with i2pd's
//! `GzipNoCompression`, and a bounded LZ77 + fixed-Huffman compressor.
//!
//! The compressor is deliberately simple and reviewable: greedy matching over a
//! 32 KiB window with hash chains, a single fixed-Huffman block, and a fallback to
//! stored blocks whenever compression would not shrink the input. Output is
//! therefore never larger than `deflate_stored` for the same input. It does not
//! implement dynamic Huffman trees, lazy matching or dictionaries, so ratios stay
//! below zlib's `-9`; every emitted stream is nevertheless standard RFC 1951 and
//! decodes with any conforming inflater.

use super::inflate::{DIST_BASE, DIST_EXTRA, LENGTH_BASE, LENGTH_EXTRA};

/// Largest LZ77 back-reference distance representable in DEFLATE.
const WINDOW: usize = 32 * 1024;
/// Shortest match worth encoding; two-byte matches cost more than two literals.
const MIN_MATCH: usize = 3;
/// Longest match representable in DEFLATE (code 285).
const MAX_MATCH: usize = 258;
/// Hash table covers three-byte prefixes; 15 bits keeps it at 128 KiB of `u32`.
const HASH_BITS: u32 = 15;
const HASH_SIZE: usize = 1 << HASH_BITS;

/// How much matching effort to spend. The variants only change the hash-chain
/// search depth; the wire format is identical.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CompressionLevel {
    /// Emit stored blocks only, matching i2pd's `GzipNoCompression` form.
    Stored,
    /// Short hash chains; suitable for latency-sensitive responses.
    Fast,
    /// Balanced default, comparable to zlib's mid levels in effort.
    #[default]
    Default,
    /// Longest hash chains; still fixed Huffman, so ratios remain modest.
    Best,
}

impl CompressionLevel {
    /// Maps a zlib-style level to the nearest effort. zlib treats `-1` as its
    /// default; levels above 9 clamp to [`CompressionLevel::Best`].
    pub fn from_zlib_level(level: i32) -> Self {
        match level {
            i32::MIN..=-1 => Self::Default,
            0 => Self::Stored,
            1..=3 => Self::Fast,
            4..=8 => Self::Default,
            _ => Self::Best,
        }
    }

    /// Maximum number of hash-chain candidates examined per position.
    fn chain_limit(self) -> usize {
        match self {
            Self::Stored => 0,
            Self::Fast => 8,
            Self::Default => 32,
            Self::Best => 128,
        }
    }

    /// gzip `XFL` hint: 4 for fastest, 2 for maximum compression, 0 otherwise.
    pub(super) fn xfl(self) -> u8 {
        match self {
            Self::Fast => 4,
            Self::Stored | Self::Best => 2,
            Self::Default => 0,
        }
    }
}

/// Encodes `input` as one or more stored (type 0) DEFLATE blocks. Always a valid
/// stream; blocks are at most 65535 bytes and the last carries BFINAL.
pub fn deflate_stored(input: &[u8]) -> Vec<u8> {
    let blocks = input.len().div_ceil(0xffff).max(1);
    let mut output = Vec::with_capacity(input.len() + blocks * 5);
    let mut offset = 0;
    loop {
        let remaining = input.len() - offset;
        let block = remaining.min(0xffff);
        let is_final = offset + block == input.len();
        output.push(if is_final { 0x01 } else { 0x00 });
        let length = block as u16;
        output.extend_from_slice(&length.to_le_bytes());
        output.extend_from_slice(&(!length).to_le_bytes());
        output.extend_from_slice(&input[offset..offset + block]);
        offset += block;
        if is_final {
            return output;
        }
    }
}

/// Compresses `input` into a raw DEFLATE stream.
///
/// The result is never larger than [`deflate_stored`] for the same input, because
/// the encoder compares both forms and keeps the smaller one. Memory use is
/// bounded by the 32 KiB window plus a 128 KiB hash table, independent of input
/// size.
pub fn deflate_compress(input: &[u8], level: CompressionLevel) -> Vec<u8> {
    // Hash positions are recorded as u32; larger inputs would alias.
    if level == CompressionLevel::Stored || input.len() > u32::MAX as usize {
        return deflate_stored(input);
    }
    let compressed = fixed_huffman_block(input, level.chain_limit());
    let stored = deflate_stored(input);
    if compressed.len() < stored.len() {
        compressed
    } else {
        stored
    }
}

/// Builds a single fixed-Huffman block (BFINAL=1, BTYPE=01) for `input`.
fn fixed_huffman_block(input: &[u8], chain_limit: usize) -> Vec<u8> {
    let mut writer = BitWriter::default();
    // BFINAL=1 followed by BTYPE=01; raw fields are written least-significant bit
    // first, so the three-bit value is 0b011.
    writer.write_bits(0b011, 3);

    let mut head = vec![u32::MAX; HASH_SIZE];
    let mut prev = vec![u32::MAX; WINDOW];
    let mut pos = 0;
    while pos < input.len() {
        let (length, distance) = find_match(input, pos, &head, &prev, chain_limit);
        if length >= MIN_MATCH {
            write_match(&mut writer, length, distance);
            // Insert every covered position so later matches can start inside this
            // one, mirroring how zlib maintains its chains.
            for offset in 0..length {
                insert(input, pos + offset, &mut head, &mut prev);
            }
            pos += length;
        } else {
            insert(input, pos, &mut head, &mut prev);
            write_literal(&mut writer, input[pos]);
            pos += 1;
        }
    }
    // End-of-block symbol 256, then zero-pad to a byte boundary.
    writer.write_code(0, 7);
    writer.finish()
}

/// Returns the longest match at `pos` as `(length, distance)`, or `(0, 0)`.
fn find_match(
    input: &[u8],
    pos: usize,
    head: &[u32],
    prev: &[u32],
    chain_limit: usize,
) -> (usize, usize) {
    if pos + MIN_MATCH > input.len() {
        return (0, 0);
    }
    let mut best_length = 0;
    let mut best_distance = 0;
    let mut candidate = head[hash(&input[pos..pos + MIN_MATCH])];
    let mut steps = 0;
    while candidate != u32::MAX && steps < chain_limit {
        let index = candidate as usize;
        let distance = pos - index;
        if distance == 0 || distance > WINDOW {
            break;
        }
        let limit = MAX_MATCH.min(input.len() - pos);
        let length = match_length(&input[index..], &input[pos..], limit);
        if length > best_length {
            best_length = length;
            best_distance = distance;
            if length == limit {
                break;
            }
        }
        let next = prev[index & (WINDOW - 1)];
        if next == u32::MAX || next >= candidate {
            break;
        }
        candidate = next;
        steps += 1;
    }
    (best_length, best_distance)
}

/// Byte-wise comparison capped at `limit` bytes. Chunked reads keep long matches
/// cheap without any unsafe code.
fn match_length(candidate: &[u8], current: &[u8], limit: usize) -> usize {
    let limit = limit.min(candidate.len()).min(current.len());
    let mut length = 0;
    while length + 8 <= limit {
        let a = u64::from_le_bytes(candidate[length..length + 8].try_into().unwrap());
        let b = u64::from_le_bytes(current[length..length + 8].try_into().unwrap());
        if a != b {
            return length + ((a ^ b).trailing_zeros() / 8) as usize;
        }
        length += 8;
    }
    while length < limit && candidate[length] == current[length] {
        length += 1;
    }
    length
}

/// Three-byte rolling hash. Collisions are harmless: candidates are verified
/// byte by byte before use.
fn hash(prefix: &[u8]) -> usize {
    let value = (u32::from(prefix[0]) << 10) ^ (u32::from(prefix[1]) << 5) ^ u32::from(prefix[2]);
    value as usize & (HASH_SIZE - 1)
}

/// Records `pos` as the newest position for its three-byte prefix.
fn insert(input: &[u8], pos: usize, head: &mut [u32], prev: &mut [u32]) {
    if pos + MIN_MATCH > input.len() {
        return;
    }
    let slot = hash(&input[pos..pos + MIN_MATCH]);
    prev[pos & (WINDOW - 1)] = head[slot];
    head[slot] = pos as u32;
}

/// Emits one literal/length symbol. Literals 0..=143 are 8 bits, 144..=255 are
/// 9 bits, per RFC 1951 section 3.2.6.
fn write_literal(writer: &mut BitWriter, byte: u8) {
    let symbol = u16::from(byte);
    if symbol < 144 {
        writer.write_code(0x30 + symbol, 8);
    } else {
        writer.write_code(0x190 + (symbol - 144), 9);
    }
}

/// Emits a length code with its extra bits and a distance code with its extras.
fn write_match(writer: &mut BitWriter, length: usize, distance: usize) {
    let index = LENGTH_BASE
        .iter()
        .rposition(|&base| usize::from(base) <= length)
        .expect("length is at least MIN_MATCH");
    let symbol = 257 + index as u16;
    let code = if symbol < 280 {
        symbol - 256
    } else {
        0xc0 + (symbol - 280)
    };
    writer.write_code(code, if symbol < 280 { 7 } else { 8 });
    writer.write_bits(
        (length - usize::from(LENGTH_BASE[index])) as u32,
        LENGTH_EXTRA[index],
    );

    let distance_index = DIST_BASE
        .iter()
        .rposition(|&base| usize::from(base) <= distance)
        .expect("distance is at least one");
    // Distance codes are a flat five-bit code, most-significant bit first.
    writer.write_code(distance_index as u16, 5);
    writer.write_bits(
        (distance - usize::from(DIST_BASE[distance_index])) as u32,
        DIST_EXTRA[distance_index],
    );
}

/// LSB-first bit sink. Huffman codes are reversed before being written because
/// DEFLATE packs them most-significant bit first.
#[derive(Default)]
struct BitWriter {
    output: Vec<u8>,
    buffer: u64,
    count: u32,
}

impl BitWriter {
    fn write_bits(&mut self, value: u32, bits: u32) {
        debug_assert!(bits <= 32);
        self.buffer |= u64::from(value) << self.count;
        self.count += bits;
        while self.count >= 8 {
            self.output.push(self.buffer as u8);
            self.buffer >>= 8;
            self.count -= 8;
        }
    }

    fn write_code(&mut self, code: u16, bits: u8) {
        let reversed = code.reverse_bits() >> (16 - u32::from(bits));
        self.write_bits(u32::from(reversed), u32::from(bits));
    }

    fn finish(mut self) -> Vec<u8> {
        if self.count > 0 {
            self.output.push(self.buffer as u8);
        }
        self.output
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::compression::inflate;

    /// Builds one fixed-Huffman block from a token list plus a trailing EOB.
    fn block(tokens: impl FnOnce(&mut BitWriter)) -> Vec<u8> {
        let mut writer = BitWriter::default();
        writer.write_bits(0b011, 3);
        tokens(&mut writer);
        writer.write_code(0, 7);
        writer.finish()
    }

    #[test]
    fn max_length_and_distance_are_encodable() {
        let history: Vec<u8> = (0..WINDOW).map(|index| index as u8).collect();
        let stream = block(|writer| {
            for &byte in &history {
                write_literal(writer, byte);
            }
            // Copy 258 bytes from exactly 32768 bytes back.
            write_match(writer, MAX_MATCH, WINDOW);
        });
        let decoded = inflate(&stream, history.len() + MAX_MATCH).unwrap();
        let mut expected = history.clone();
        expected.extend_from_slice(&history[..MAX_MATCH]);
        assert_eq!(decoded, expected);
    }
}
