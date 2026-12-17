//! IEEE CRC-32 (reflected, polynomial `0xEDB88320`). This detects accidental
//! corruption only; it is never a MAC, signature or attacker-resistant hash.
//! Shared by storage records and gzip/ZIP container framing.

/// Advances a raw CRC register over one chunk. Callers pass `!0` as the seed and
/// invert the final value; a seed of `0` resumes an already-inverted checksum.
pub fn update(register: u32, chunk: &[u8]) -> u32 {
    let mut crc = register;
    for byte in chunk {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    crc
}

/// One-shot CRC-32 over the concatenation of `parts`.
pub fn ieee(parts: &[&[u8]]) -> u32 {
    let mut crc = !0u32;
    for part in parts {
        crc = update(crc, part);
    }
    !crc
}
