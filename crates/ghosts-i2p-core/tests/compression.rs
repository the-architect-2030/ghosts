//! DEFLATE/gzip/ZIP tests. Real gzip and ZIP fixtures were produced once with the
//! system `gzip`/`python-zlib` tools and embedded as data below; no tooling runs
//! during the test. Synthetic archives exercise rejection paths only.

use ghosts_i2p_core::compression::*;

/// Decodes an even-length lowercase/uppercase hex string into bytes.
fn hex(text: &str) -> Vec<u8> {
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    assert!(compact.len().is_multiple_of(2), "hex must have even length");
    (0..compact.len() / 2)
        .map(|i| u8::from_str_radix(&compact[i * 2..i * 2 + 2], 16).unwrap())
        .collect()
}

/// `gzip -n -9` of `b"hello, world!"` (single fixed-Huffman block).
const HELLO_FIXED: &str = "1f8b0800000000000203cb48cdc9c9d75128cf2fca49510400138d98580d000000";

/// `gzip -n -9` of a 900-byte repetitive pattern (single dynamic-Huffman block).
const DYN60: &str = "1f8b08000000000002ff65ce3b0ac2001400c11305f27e6ac881345584787fb476ba65ab39f2bd3c5fe7f5b996e397ebbaeec7ff0a57bacad5ae71dd5c77d7c3b5b1427da80ff5a13ed487fa501fea437da84ff5a93ed5a7fa549fea537daa4ff5a9bed497fa525fea4b7da92ff5a5bed497fa56dfea5b7dab6ff5adbed5b7fa56dfea47fda81ff5a37ed48ffa513fea47fd6cfb174bcc59bd74040000";

/// The i2pd `GzipNoCompression` / zlib-level-0 form of `b"hello, world!"`.
const HELLO_STORED: &str =
    "1f8b08000000000002ff010d00f2ff68656c6c6f2c20776f726c6421138d98580d000000";

/// A python-zipfile archive with a stored and a deflated entry.
const SAMPLE_ZIP: &str = "504b03041400000000001ab5525d138d98580d0000000d0000000a000000726561646d652e74787468656c6c6f2c20776f726c6421504b03041400000008001ab5525d264c0bb71a010000000400000c0000006469722f646174612e62696e6360646266616563e7e0e4e2e6e1e5e3171014121611151397909492969195935750545256515553d7d0d4d2d6d1d5d33730343236313533b7b0b4b2b6b1b5b37770747276717573f7f0f4f2f6f1f5f30f080c0a0e090d0b8f888c8a8e898d8b4f484c4a4e494d4bcfc8cccacec9cdcb2f282c2a2e292d2bafa8acaaaea9adab6f686c6a6e696d6befe8eceaeee9edeb9f3071d2e42953a74d9f3173d6ec3973e7cd5fb070d1e2254b972d5fb172d5ea356bd7addfb071d3e62d5bb76ddfb173d7ee3d7bf7ed3f70f0d0e123478f1d3f71f2d4e93367cf9dbf70f1d2e52b57af5dbf71f3d6ed3b77efdd7ff0f0d1e3274f9f3d7ff1f2d5eb376fdfbdfff0f1d3e72f5fbf7dfff1f3d7ef3f7ffffd6718f5ff68fcb38edcf40f00504b010214031400000000001ab5525d138d98580d0000000d0000000a0000000000000000000000800100000000726561646d652e747874504b010214031400000008001ab5525d264c0bb71a010000000400000c00000000000000000000008001350000006469722f646174612e62696e504b0506000000000200020072000000790100000000";

fn dynamic_expected() -> Vec<u8> {
    let mut out = String::new();
    for index in 0..60 {
        out.push_str(&format!("i2p-ghosts-i2p-{index:03};"));
    }
    out.into_bytes()
}

#[test]
fn gunzip_decodes_real_fixed_and_dynamic_streams() {
    assert_eq!(
        gunzip(&hex(HELLO_FIXED), 1 << 20).unwrap(),
        b"hello, world!"
    );
    assert_eq!(gunzip(&hex(DYN60), 1 << 20).unwrap(), dynamic_expected());
    // Raw DEFLATE body (skip the 10-byte header) decodes without the trailer.
    let stream = hex(DYN60);
    assert_eq!(inflate(&stream[10..], 1 << 20).unwrap(), dynamic_expected());
}

#[test]
fn stored_encoder_is_i2pd_compatible_and_round_trips() {
    let data = b"hello, world!";
    assert_eq!(gzip_stored(data), hex(HELLO_STORED));
    assert_eq!(gunzip(&gzip_stored(data), 1 << 20).unwrap(), data);
    assert_eq!(gunzip(&hex(HELLO_STORED), 1 << 20).unwrap(), data);
}

#[test]
fn stored_encoder_handles_empty_and_multi_block_inputs() {
    for size in [0usize, 1, 65_534, 65_535, 65_536, 200_000] {
        let data: Vec<u8> = (0..size).map(|index| (index % 251) as u8).collect();
        let stream = gzip_stored(&data);
        let blocks = size.div_ceil(0xffff).max(1);
        assert_eq!(stream.len(), data.len() + 18 + blocks * 5);
        assert_eq!(gunzip(&stream, size + 1).unwrap(), data);
        assert_eq!(inflate(&stream[10..], size + 1).unwrap(), data);
    }
}

/// Deterministic pseudo-random bytes (splitmix64); tests never use OS entropy.
fn pseudo_random(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed;
    let mut next = || {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (z ^ (z >> 31)) as u8
    };
    (0..len).map(|_| next()).collect()
}

#[test]
fn level_mapping_follows_zlib_conventions() {
    assert_eq!(
        CompressionLevel::from_zlib_level(0),
        CompressionLevel::Stored
    );
    assert_eq!(CompressionLevel::from_zlib_level(1), CompressionLevel::Fast);
    assert_eq!(
        CompressionLevel::from_zlib_level(6),
        CompressionLevel::Default
    );
    assert_eq!(CompressionLevel::from_zlib_level(9), CompressionLevel::Best);
    assert_eq!(
        CompressionLevel::from_zlib_level(-1),
        CompressionLevel::Default
    );
    assert_eq!(
        CompressionLevel::from_zlib_level(42),
        CompressionLevel::Best
    );
}

#[test]
fn compressor_round_trips_every_level_and_never_expands() {
    let mut distant = vec![b'a'; 32 * 1024];
    distant.extend_from_slice(&[b'a'; 512]);
    let inputs = vec![
        Vec::new(),
        b"x".to_vec(),
        b"hello, world!".to_vec(),
        dynamic_expected(),
        vec![b'z'; 70_000],
        distant,
        pseudo_random(50_000, 11),
    ];
    for level in [
        CompressionLevel::Stored,
        CompressionLevel::Fast,
        CompressionLevel::Default,
        CompressionLevel::Best,
    ] {
        for input in &inputs {
            let stream = gzip_compress(input, level);
            assert_eq!(
                gunzip(&stream, input.len() + 1).unwrap(),
                *input,
                "level {level:?}, {} bytes",
                input.len()
            );
            assert_eq!(inflate(&stream[10..], input.len() + 1).unwrap(), *input);
            assert!(
                stream.len() <= gzip_stored(input).len(),
                "level {level:?} expanded {} bytes",
                input.len()
            );
        }
    }
}

#[test]
fn compressor_uses_back_references_and_falls_back_to_stored() {
    // A strictly periodic body compresses through long matches; the numbered
    // fixture above only shares its 11-byte prefix, so it is a weaker case.
    let text = "ghosts-i2p-compression-".repeat(60).into_bytes();
    let stream = gzip_compress(&text, CompressionLevel::Default);
    assert!(
        stream.len() * 8 < text.len(),
        "compressed {} of {}",
        stream.len(),
        text.len()
    );
    // Fixed-Huffman block: BFINAL=1, BTYPE=01.
    assert_eq!(stream[10] & 0x07, 0b011);
    // Incompressible data must not be inflated by the Huffman coder.
    let noise = pseudo_random(4096, 99);
    assert_eq!(
        deflate_compress(&noise, CompressionLevel::Best),
        deflate_stored(&noise)
    );
}

#[test]
fn compressor_matches_externally_verified_vector() {
    // Produced by this encoder for b"ghosts-i2p" and decoded independently with
    // python3 zlib.decompress before being pinned here.
    let stream = gzip_compress(b"ghosts-i2p", CompressionLevel::Default);
    assert_eq!(
        stream,
        hex("1f8b08000000000000ff4bcfc82f2e29d6cd342a0000ab5bab650a000000")
    );
    assert_eq!(gunzip(&stream, 64).unwrap(), b"ghosts-i2p");
}

#[test]
fn gunzip_rejects_corruption_truncation_and_bombs() {
    let mut corrupt = hex(HELLO_FIXED);
    let last = corrupt.len() - 1;
    corrupt[last] ^= 0xff; // ISIZE tamper
    assert_eq!(
        gunzip(&corrupt, 1 << 20),
        Err(CompressionError::SizeMismatch)
    );
    let mut corrupt = hex(HELLO_FIXED);
    let crc_index = corrupt.len() - 5;
    corrupt[crc_index] ^= 0xff; // CRC32 tamper
    assert_eq!(gunzip(&corrupt, 1 << 20), Err(CompressionError::Checksum));
    let stream = hex(HELLO_FIXED);
    assert!(matches!(
        gunzip(&stream[..10], 1 << 20),
        Err(CompressionError::Header)
    ));
    assert!(matches!(
        gunzip(&stream[..stream.len() - 1], 1 << 20),
        Err(CompressionError::Truncated)
    ));
    let mut bad_magic = stream.clone();
    bad_magic[0] = 0;
    assert_eq!(gunzip(&bad_magic, 1 << 20), Err(CompressionError::Header));
    let mut bad_method = stream.clone();
    bad_method[2] = 7;
    assert_eq!(
        gunzip(&bad_method, 1 << 20),
        Err(CompressionError::Unsupported)
    );
    let mut reserved = stream.clone();
    reserved[3] = 0xe0;
    assert_eq!(gunzip(&reserved, 1 << 20), Err(CompressionError::Header));
    // A tiny cap turns a highly compressible member into a bomb rejection.
    assert_eq!(gunzip(&hex(DYN60), 16), Err(CompressionError::OutputLimit));
}

#[test]
fn inflate_rejects_reserved_block_type_and_bad_stored_lengths() {
    // BFINAL=1, BTYPE=11 (reserved).
    assert_eq!(inflate(&[0x07], 64), Err(CompressionError::InvalidBlock));
    // Stored block with a LEN/NLEN complement mismatch.
    assert_eq!(
        inflate(&[0x01, 0x03, 0x00, 0x00, 0xff], 64),
        Err(CompressionError::InvalidLength)
    );
    assert_eq!(inflate(&[], 64), Err(CompressionError::Truncated));
}

/// Builds a minimal single-entry ZIP with a configurable name/method/flags.
/// Names are stored verbatim; the CRC field is zero because list-level tests fail
/// before any payload is verified.
fn synthetic_zip(name: &[u8], method: u16, flags: u16) -> Vec<u8> {
    let mut out = Vec::new();
    let name_len = name.len() as u16;
    let data = b"payload";
    // Local file header.
    out.extend_from_slice(&[0x50, 0x4b, 0x03, 0x04]);
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&method.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // time
    out.extend_from_slice(&0u16.to_le_bytes()); // date
    out.extend_from_slice(&0u32.to_le_bytes()); // crc
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // extra
    out.extend_from_slice(name);
    out.extend_from_slice(data);
    let local_offset = 0u32;
    let central_offset = out.len() as u32;
    // Central directory entry.
    out.extend_from_slice(&[0x50, 0x4b, 0x01, 0x02]);
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&method.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // extra
    out.extend_from_slice(&0u16.to_le_bytes()); // comment
    out.extend_from_slice(&0u16.to_le_bytes()); // disk
    out.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
    out.extend_from_slice(&0u32.to_le_bytes()); // external attrs
    out.extend_from_slice(&local_offset.to_le_bytes());
    out.extend_from_slice(name);
    let central_size = out.len() as u32 - central_offset;
    // End of central directory.
    out.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06]);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&central_size.to_le_bytes());
    out.extend_from_slice(&central_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[test]
fn zip_lists_and_extracts_stored_and_deflated_entries() {
    let archive = hex(SAMPLE_ZIP);
    let limits = ZipLimits::default();
    let entries = list_entries(&archive, &limits).unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].name, "readme.txt");
    assert_eq!(entries[0].method, 0);
    assert_eq!(entries[1].name, "dir/data.bin");
    assert_eq!(entries[1].method, 8);
    assert_eq!(
        extract_entry(&archive, &entries[0], limits.max_output).unwrap(),
        b"hello, world!"
    );
    let expected: Vec<u8> = (0..256u16)
        .map(|value| value as u8)
        .collect::<Vec<_>>()
        .repeat(4);
    assert_eq!(
        extract_entry(&archive, &entries[1], limits.max_output).unwrap(),
        expected
    );
    // A per-entry cap smaller than the declared size is enforced.
    assert_eq!(
        extract_entry(&archive, &entries[1], 16),
        Err(ArchiveError::Compression(CompressionError::OutputLimit))
    );
}

#[test]
fn zip_rejects_traversal_absolute_and_encrypted_entries() {
    for name in [
        "../evil",
        "a/../../b",
        "/abs",
        "C:evil",
        "a\\b",
        "a//b",
        "a/./b",
    ] {
        let archive = synthetic_zip(name.as_bytes(), 0, 0);
        assert_eq!(
            list_entries(&archive, &ZipLimits::default()),
            Err(ArchiveError::UnsafeName),
            "name {name:?} should be rejected"
        );
    }
    assert_eq!(
        list_entries(&synthetic_zip(b"ok.txt", 0, 0x0001), &ZipLimits::default()),
        Err(ArchiveError::Encrypted)
    );
    assert_eq!(
        list_entries(&synthetic_zip(b"ok.txt", 12, 0), &ZipLimits::default()),
        Err(ArchiveError::UnsupportedMethod)
    );
}

#[test]
fn zip_rejects_limits_zip64_multidisk_and_truncation() {
    let archive = synthetic_zip(b"ok.txt", 0, 0);
    let tiny = ZipLimits {
        max_entries: 0,
        ..ZipLimits::default()
    };
    assert_eq!(list_entries(&archive, &tiny), Err(ArchiveError::EntryLimit));
    // EOCD total-entries sentinel marks ZIP64.
    let mut zip64 = archive.clone();
    let eocd = zip64.len() - 22;
    zip64[eocd + 10..eocd + 12].copy_from_slice(&0xffffu16.to_le_bytes());
    zip64[eocd + 8..eocd + 10].copy_from_slice(&0xffffu16.to_le_bytes());
    assert_eq!(
        list_entries(&zip64, &ZipLimits::default()),
        Err(ArchiveError::Zip64Unsupported)
    );
    // Non-zero disk number marks a spanned archive.
    let mut multidisk = archive.clone();
    multidisk[eocd + 4..eocd + 6].copy_from_slice(&1u16.to_le_bytes());
    assert_eq!(
        list_entries(&multidisk, &ZipLimits::default()),
        Err(ArchiveError::MultiDisk)
    );
    assert_eq!(
        list_entries(&archive[..archive.len() - 3], &ZipLimits::default()),
        Err(ArchiveError::NotArchive)
    );
    assert_eq!(
        list_entries(b"not a zip at all", &ZipLimits::default()),
        Err(ArchiveError::NotArchive)
    );
}

#[test]
fn archive_name_safety_covers_edge_cases() {
    assert!(is_safe_archive_name("dir/file.txt", 1024));
    assert!(is_safe_archive_name("dir/", 1024));
    assert!(!is_safe_archive_name("", 1024));
    assert!(!is_safe_archive_name("..", 1024));
    assert!(!is_safe_archive_name("a/../b", 1024));
    assert!(!is_safe_archive_name("a\0b", 1024));
    assert!(!is_safe_archive_name("toolong", 3));
}
