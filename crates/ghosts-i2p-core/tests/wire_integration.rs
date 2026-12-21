//! Synthetic composition fixture, deliberately not an I2P message format.
use ghosts_i2p_core::wire::{
    ByteCursor, ByteWriter, LengthPrefix, MessageId, RouterHash, WireError, checked_output_size,
};
use std::error::Error;

const FRAME: &[u8] = &[
    0x12, 0x34, 0x56, 0x78, // message ID, BE
    0xef, 0xcd, 0xab, 0x89, 0x67, 0x45, 0x23, 0x01, // counter, LE
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
    26, 27, 28, 29, 30, 31, 0, 3, 0x61, 0x62, 0x63, // BE u16 length, payload "abc"
];

fn parse(input: &[u8]) -> Result<(MessageId, u64, RouterHash, &[u8]), WireError> {
    let mut cursor = ByteCursor::new(input);
    let id = MessageId::new(cursor.read_u32_be()?);
    let counter = cursor.read_u64_le()?;
    let hash = RouterHash::from_bytes(cursor.read_array()?);
    let payload = cursor.read_length_prefixed(LengthPrefix::U16Be, 3)?;
    cursor.finish()?;
    Ok((id, counter, hash, payload))
}

#[test]
fn typed_reader_and_bounded_writer_compose_against_a_fixed_fixture() {
    let (id, counter, router, payload) = parse(FRAME).unwrap();
    assert_eq!(id.value(), 0x12345678);
    assert_eq!(counter, 0x0123456789abcdef);
    assert_eq!(router.as_bytes(), &std::array::from_fn(|i| i as u8));
    assert_eq!(payload, b"abc");

    let size = checked_output_size(
        &[
            4,
            8,
            RouterHash::LEN,
            LengthPrefix::U16Be.checked_size(3, 3).unwrap(),
        ],
        49,
    )
    .unwrap();
    assert_eq!(size, FRAME.len());
    let mut buffer = vec![0; size];
    let mut writer = ByteWriter::new(&mut buffer);
    writer.write_u32_be(id.value()).unwrap();
    writer.write_u64_le(counter).unwrap();
    writer.write_bytes(router.as_bytes()).unwrap();
    writer
        .write_length_prefixed(LengthPrefix::U16Be, payload, 3)
        .unwrap();
    assert_eq!(writer.written(), FRAME);
}

#[test]
fn whole_fixture_rejects_every_truncation_and_trailing_bytes() {
    for length in 0..FRAME.len() {
        assert!(matches!(
            parse(&FRAME[..length]),
            Err(WireError::Truncated(_))
        ));
    }
    let mut input = FRAME.to_vec();
    input.push(0);
    assert_eq!(
        parse(&input).unwrap_err(),
        WireError::TrailingBytes {
            offset: FRAME.len(),
            remaining: 1
        }
    );
}

#[test]
fn length_byte_mutations_follow_an_independent_expected_classification() {
    for value in 0..=u8::MAX {
        let mut input = FRAME.to_vec();
        input[45] = value;
        let result = parse(&input);
        match value {
            0..=2 => assert!(matches!(result, Err(WireError::TrailingBytes { .. }))),
            3 => assert!(result.is_ok()),
            _ => assert!(matches!(result, Err(WireError::LimitExceeded { .. }))),
        }
    }
}

#[test]
fn every_error_variant_has_metadata_only_diagnostics_and_correct_error_chaining() {
    let truncated = ghosts_i2p_core::wire::TruncatedInput {
        offset: 1,
        needed: 4,
        remaining: 2,
    };
    let cases = [
        (
            WireError::Truncated(truncated),
            "truncated input at offset 1: needed 4 bytes, 2 remaining",
        ),
        (
            WireError::OutputTooSmall {
                offset: 1,
                needed: 4,
                remaining: 2,
            },
            "output too small at offset 1: needed 4 bytes, 2 remaining",
        ),
        (
            WireError::LimitExceeded {
                offset: 1,
                length: 4,
                limit: 2,
            },
            "field at offset 1: length 4 exceeds limit 2",
        ),
        (
            WireError::LengthOverflow { offset: 1 },
            "length overflow at offset 1",
        ),
        (
            WireError::InvalidCheckpoint { offset: 1 },
            "invalid checkpoint at offset 1",
        ),
        (
            WireError::TrailingBytes {
                offset: 1,
                remaining: 2,
            },
            "trailing bytes at offset 1: 2 remaining",
        ),
        (
            WireError::InvalidLength {
                expected: 4,
                actual: 2,
            },
            "invalid fixed length: expected 4 bytes, got 2",
        ),
    ];
    for (error, message) in cases {
        assert_eq!(error.to_string(), message);
        assert_eq!(
            error.source().is_some(),
            matches!(error, WireError::Truncated(_))
        );
    }
    assert_eq!(WireError::from(truncated), WireError::Truncated(truncated));
}
