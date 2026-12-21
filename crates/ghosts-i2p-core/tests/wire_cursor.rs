use ghosts_i2p_core::wire::{ByteCursor, TruncatedInput};
use std::error::Error;

#[test]
fn empty_input_allows_only_empty_reads() {
    let mut cursor = ByteCursor::new(&[]);

    assert_eq!(cursor.position(), 0);
    assert_eq!(cursor.remaining(), 0);
    assert!(cursor.is_empty());
    assert_eq!(cursor.read_bytes(0), Ok(&[][..]));
    let error = TruncatedInput {
        offset: 0,
        needed: 1,
        remaining: 0,
    };
    assert_eq!(cursor.read_bytes(1), Err(error));
    assert_eq!(cursor.read_u8(), Err(error));
    assert_eq!(cursor.position(), 0);
    assert_eq!(cursor.remaining(), 0);
}

#[test]
fn reads_independent_expected_bytes_in_order() {
    let mut cursor = ByteCursor::new(&[0x12, 0x34, 0x80, 0xff]);

    assert!(!cursor.is_empty());
    assert_eq!(cursor.read_u8(), Ok(0x12));
    assert_eq!(cursor.position(), 1);
    assert_eq!(cursor.remaining(), 3);
    assert_eq!(cursor.read_bytes(2), Ok(&[0x34, 0x80][..]));
    assert_eq!(cursor.position(), 3);
    assert_eq!(cursor.remaining(), 1);
    assert_eq!(cursor.read_u8(), Ok(0xff));
    assert_eq!(cursor.position(), 4);
    assert!(cursor.is_empty());
}

#[test]
fn reads_every_byte_value_without_signed_conversion() {
    for expected in u8::MIN..=u8::MAX {
        let input = [expected];
        let mut cursor = ByteCursor::new(&input);
        assert_eq!(cursor.read_u8(), Ok(expected));
        assert_eq!(cursor.position(), 1);
        assert!(cursor.is_empty());
    }
}

#[test]
fn zero_length_reads_do_not_advance_at_any_position() {
    let input = [0x12, 0x34, 0x56];
    for offset in 0..=input.len() {
        let mut cursor = ByteCursor::new(&input);
        cursor.read_bytes(offset).expect("valid prefix");

        assert_eq!(cursor.read_bytes(0), Ok(&[][..]));
        assert_eq!(cursor.read_bytes(0), Ok(&[][..]));
        assert_eq!(cursor.position(), offset);
        assert_eq!(cursor.remaining(), input.len() - offset);
        assert_eq!(
            cursor.read_bytes(input.len() - offset),
            Ok(&input[offset..])
        );
    }
}

#[test]
fn failed_bulk_read_preserves_input_and_allows_recovery() {
    let mut cursor = ByteCursor::new(&[0x12, 0x34, 0x56]);
    assert_eq!(cursor.read_u8(), Ok(0x12));

    assert_eq!(
        cursor.read_bytes(4),
        Err(TruncatedInput {
            offset: 1,
            needed: 4,
            remaining: 2,
        })
    );
    assert_eq!(cursor.position(), 1);
    assert_eq!(cursor.remaining(), 2);
    assert_eq!(cursor.read_bytes(2), Ok(&[0x34, 0x56][..]));
}

#[test]
fn reads_at_end_report_the_original_input_length_as_offset() {
    let mut cursor = ByteCursor::new(&[0x12, 0x34]);
    assert_eq!(cursor.read_bytes(2), Ok(&[0x12, 0x34][..]));
    let error = TruncatedInput {
        offset: 2,
        needed: 1,
        remaining: 0,
    };

    assert_eq!(cursor.read_u8(), Err(error));
    assert_eq!(cursor.read_bytes(1), Err(error));
    assert_eq!(cursor.read_bytes(0), Ok(&[][..]));
    assert_eq!(cursor.position(), 2);
    assert!(cursor.is_empty());
}

#[test]
fn maximum_requested_length_does_not_overflow_or_advance() {
    let mut cursor = ByteCursor::new(&[0x12, 0x34, 0x56]);
    assert_eq!(cursor.read_u8(), Ok(0x12));

    assert_eq!(
        cursor.read_bytes(usize::MAX),
        Err(TruncatedInput {
            offset: 1,
            needed: usize::MAX,
            remaining: 2,
        })
    );
    assert_eq!(cursor.position(), 1);
    assert_eq!(cursor.remaining(), 2);
    assert_eq!(cursor.read_u8(), Ok(0x34));
}

#[test]
fn every_truncation_of_a_fixed_field_is_rejected_without_consumption() {
    let field = [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0];
    for available in 0..field.len() {
        let mut cursor = ByteCursor::new(&field[..available]);
        assert_eq!(
            cursor.read_bytes(field.len()),
            Err(TruncatedInput {
                offset: 0,
                needed: 8,
                remaining: available,
            })
        );
        assert_eq!(cursor.position(), 0);
        assert_eq!(cursor.remaining(), available);
        assert_eq!(cursor.read_bytes(available), Ok(&field[..available]));
    }
}

#[test]
fn all_small_offsets_and_lengths_obey_bounds_and_consumption_contracts() {
    let input = [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0];
    for offset in 0..=input.len() {
        for length in 0..=input.len() + 1 {
            let mut cursor = ByteCursor::new(&input);
            cursor.read_bytes(offset).expect("valid prefix");
            let result = cursor.read_bytes(length);

            if length <= input.len() - offset {
                assert_eq!(result, Ok(&input[offset..offset + length]));
                assert_eq!(cursor.position(), offset + length);
                assert_eq!(cursor.remaining(), input.len() - offset - length);
            } else {
                assert_eq!(
                    result,
                    Err(TruncatedInput {
                        offset,
                        needed: length,
                        remaining: input.len() - offset,
                    })
                );
                assert_eq!(cursor.position(), offset);
                assert_eq!(cursor.remaining(), input.len() - offset);
                assert_eq!(
                    cursor.read_bytes(input.len() - offset),
                    Ok(&input[offset..])
                );
            }
        }
    }
}

#[test]
fn returned_slices_borrow_original_input_and_outlive_the_cursor() {
    let input = [0x12, 0x34, 0x56, 0x78];
    let (first, second) = {
        let mut cursor = ByteCursor::new(&input);
        cursor.read_u8().expect("first byte");
        let first = cursor.read_bytes(2).expect("middle bytes");
        let second = cursor.read_bytes(1).expect("last byte");
        (first, second)
    };

    assert_eq!(first, &[0x34, 0x56]);
    assert_eq!(second, &[0x78]);
    assert_eq!(first.as_ptr(), input[1..].as_ptr());
    assert_eq!(second.as_ptr(), input[3..].as_ptr());
}

#[test]
fn debug_output_contains_metadata_without_input_bytes() {
    let mut cursor = ByteCursor::new(b"sensitive-key");
    cursor.read_u8().expect("first byte");

    assert_eq!(
        format!("{cursor:?}"),
        "ByteCursor { position: 1, remaining: 12, .. }"
    );
}

#[test]
fn truncation_error_has_structured_fields_and_standard_error_behavior() {
    let mut cursor = ByteCursor::new(&[0x12, 0x34, 0x56]);
    cursor.read_bytes(2).expect("prefix");
    let error = cursor.read_bytes(4).expect_err("truncated field");

    assert_eq!((error.offset, error.needed, error.remaining), (2, 4, 1));
    assert_eq!(
        error.to_string(),
        "truncated input at offset 2: needed 4 bytes, 1 remaining"
    );
    let standard_error: &dyn Error = &error;
    assert!(standard_error.source().is_none());
}
