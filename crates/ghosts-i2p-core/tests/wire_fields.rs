use ghosts_i2p_core::wire::{
    ByteCursor, ByteWriter, LengthPrefix, TruncatedInput, WireError, checked_output_size,
};

const CASES: [(LengthPrefix, &[u8]); 5] = [
    (LengthPrefix::U8, &[3, 0x12, 0x34, 0x56]),
    (LengthPrefix::U16Be, &[0, 3, 0x12, 0x34, 0x56]),
    (LengthPrefix::U16Le, &[3, 0, 0x12, 0x34, 0x56]),
    (LengthPrefix::U32Be, &[0, 0, 0, 3, 0x12, 0x34, 0x56]),
    (LengthPrefix::U32Le, &[3, 0, 0, 0, 0x12, 0x34, 0x56]),
];

#[test]
fn length_prefixed_fields_match_independent_wire_vectors() {
    for (prefix, wire) in CASES {
        let mut cursor = ByteCursor::new(wire);
        let payload = cursor.read_length_prefixed(prefix, 3).unwrap();
        assert_eq!(payload, &[0x12, 0x34, 0x56]);
        assert_eq!(payload.as_ptr(), wire[prefix.width()..].as_ptr());
        assert!(cursor.finish().is_ok());

        let mut output = vec![0; wire.len()];
        let mut writer = ByteWriter::new(&mut output);
        writer
            .write_length_prefixed(prefix, &[0x12, 0x34, 0x56], 3)
            .unwrap();
        assert_eq!(writer.written(), wire);
    }
}

#[test]
fn every_field_truncation_rolls_back_prefix_and_payload() {
    for (prefix, wire) in CASES {
        let mut input = vec![0xaa];
        input.extend_from_slice(wire);
        for available in 0..wire.len() {
            let mut cursor = ByteCursor::new(&input[..1 + available]);
            cursor.read_u8().unwrap();
            let expected = if available < prefix.width() {
                TruncatedInput {
                    offset: 1,
                    needed: prefix.width(),
                    remaining: available,
                }
            } else {
                TruncatedInput {
                    offset: 1 + prefix.width(),
                    needed: 3,
                    remaining: available - prefix.width(),
                }
            };
            assert_eq!(
                cursor.read_length_prefixed(prefix, 3),
                Err(WireError::Truncated(expected))
            );
            assert_eq!(cursor.position(), 1);
            assert_eq!(cursor.read_bytes(available), Ok(&wire[..available]));
        }
    }
}

#[test]
fn every_small_output_capacity_failure_preserves_the_whole_field() {
    for (prefix, wire) in CASES {
        for available in 0..wire.len() {
            let mut output = vec![0xcc; 1 + available];
            {
                let mut writer = ByteWriter::new(&mut output);
                writer.write_u8(0xaa).unwrap();
                assert_eq!(
                    writer.write_length_prefixed(prefix, &[0x12, 0x34, 0x56], 3),
                    Err(WireError::OutputTooSmall {
                        offset: 1,
                        needed: wire.len(),
                        remaining: available
                    })
                );
                assert_eq!(writer.position(), 1);
                assert_eq!(writer.written(), &[0xaa]);
            }
            assert_eq!(output[0], 0xaa);
            assert!(output[1..].iter().all(|byte| *byte == 0xcc));
        }
    }
}

#[test]
fn policy_limits_are_checked_before_consuming_or_writing_fields() {
    for (prefix, wire) in CASES {
        let mut cursor = ByteCursor::new(wire);
        assert_eq!(
            cursor.read_length_prefixed(prefix, 2),
            Err(WireError::LimitExceeded {
                offset: 0,
                length: 3,
                limit: 2,
            })
        );
        assert_eq!(cursor.position(), 0);
        assert_eq!(
            cursor.read_length_prefixed(prefix, 3),
            Ok(&[0x12, 0x34, 0x56][..])
        );
        let mut buffer = [0xcc; 8];
        {
            let mut writer = ByteWriter::new(&mut buffer);
            writer.write_u8(0xaa).unwrap();
            assert_eq!(
                writer.write_length_prefixed(prefix, &[0x12, 0x34, 0x56], 2),
                Err(WireError::LimitExceeded {
                    offset: 1,
                    length: 3,
                    limit: 2
                })
            );
            assert_eq!(writer.position(), 1);
        }
        assert_eq!(buffer, [0xaa, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc]);
    }
}

#[test]
fn zero_policy_limit_allows_only_empty_fields_for_every_prefix() {
    for (prefix, _) in CASES {
        let input = [0; 4];
        let mut cursor = ByteCursor::new(&input[..prefix.width()]);
        assert_eq!(cursor.read_length_prefixed(prefix, 0), Ok(&[][..]));
        assert!(cursor.finish().is_ok());
        let mut output = [0xcc; 4];
        let mut writer = ByteWriter::new(&mut output[..prefix.width()]);
        writer.write_length_prefixed(prefix, &[], 0).unwrap();
        assert_eq!(writer.written(), &input[..prefix.width()]);
        assert!(writer.write_length_prefixed(prefix, &[1], 0).is_err());
        assert_eq!(writer.position(), prefix.width());
    }
}

#[test]
fn maximum_u8_and_u16_lengths_are_supported_without_wrapping() {
    for prefix in [LengthPrefix::U8, LengthPrefix::U16Be, LengthPrefix::U16Le] {
        let length = prefix.max_length();
        let payload = vec![0x12; length];
        let mut output = vec![0; prefix.width() + length];
        let mut writer = ByteWriter::new(&mut output);
        writer
            .write_length_prefixed(prefix, &payload, usize::MAX)
            .unwrap();
        assert!(
            writer.written()[..prefix.width()]
                .iter()
                .all(|byte| *byte == 0xff)
        );
        assert_eq!(&writer.written()[prefix.width()..], payload);
        let mut cursor = ByteCursor::new(writer.written());
        assert_eq!(
            cursor.read_length_prefixed(prefix, length),
            Ok(payload.as_slice())
        );
        assert!(cursor.finish().is_ok());

        let too_long = vec![0x34; length + 1];
        let mut small = [0xcc; 8];
        {
            let mut writer = ByteWriter::new(&mut small);
            assert_eq!(
                writer.write_length_prefixed(prefix, &too_long, usize::MAX),
                Err(WireError::LimitExceeded {
                    offset: 0,
                    length: length + 1,
                    limit: length
                })
            );
            assert_eq!(writer.position(), 0);
        }
        assert_eq!(small, [0xcc; 8]);
    }
}

#[test]
fn huge_u32_prefix_is_rejected_without_any_payload_allocation() {
    for prefix in [LengthPrefix::U32Be, LengthPrefix::U32Le] {
        let mut cursor = ByteCursor::new(&[0xff; 4]);
        assert_eq!(
            cursor.read_length_prefixed(prefix, 64),
            Err(WireError::LimitExceeded {
                offset: 0,
                length: prefix.max_length(),
                limit: 64,
            })
        );
        assert_eq!(cursor.position(), 0);
        let result = cursor.read_length_prefixed(prefix, usize::MAX);
        if prefix.max_length().checked_add(4).is_none() {
            assert_eq!(result, Err(WireError::LengthOverflow { offset: 0 }));
        } else {
            assert_eq!(
                result,
                Err(WireError::Truncated(TruncatedInput {
                    offset: 4,
                    needed: prefix.max_length(),
                    remaining: 0,
                }))
            );
        }
        assert_eq!(cursor.position(), 0);
    }
}

#[test]
fn size_calculation_checks_exact_limits_prefix_ranges_and_integer_overflow() {
    assert_eq!(checked_output_size(&[], 0), Ok(0));
    assert_eq!(checked_output_size(&[2, 3, 0], 5), Ok(5));
    assert_eq!(
        checked_output_size(&[2, 3], 4),
        Err(WireError::LimitExceeded {
            offset: 0,
            length: 5,
            limit: 4,
        })
    );
    assert_eq!(
        checked_output_size(&[usize::MAX, 1], usize::MAX),
        Err(WireError::LengthOverflow { offset: 0 })
    );
    assert_eq!(
        checked_output_size(&[1, usize::MAX], usize::MAX),
        Err(WireError::LengthOverflow { offset: 0 })
    );
    for (prefix, _) in CASES {
        assert_eq!(prefix.checked_size(0, 0), Ok(prefix.width()));
        assert_eq!(prefix.checked_size(3, 3), Ok(prefix.width() + 3));
        assert!(prefix.checked_size(3, 2).is_err());
        assert!(prefix.checked_size(usize::MAX, usize::MAX).is_err());
    }
    assert!(LengthPrefix::U8.checked_size(256, usize::MAX).is_err());
    assert!(LengthPrefix::U16Be.checked_size(65536, usize::MAX).is_err());
}

#[test]
fn deterministic_prefix_mutation_enforces_length_policy_and_atomicity() {
    for declared in 0..=u8::MAX {
        let input = [declared, 0x12, 0x34, 0x56, 0x78];
        let mut cursor = ByteCursor::new(&input);
        let result = cursor.read_length_prefixed(LengthPrefix::U8, 4);
        if declared <= 4 {
            assert_eq!(result, Ok(&input[1..1 + usize::from(declared)]));
            assert_eq!(cursor.position(), 1 + usize::from(declared));
        } else {
            assert!(matches!(result, Err(WireError::LimitExceeded { .. })));
            assert_eq!(cursor.position(), 0);
        }
        // With a larger policy, lengths beyond the available payload truncate.
        let mut cursor = ByteCursor::new(&input);
        let result = cursor.read_length_prefixed(LengthPrefix::U8, 255);
        if declared > 4 {
            assert!(matches!(result, Err(WireError::Truncated(_))));
            assert_eq!(cursor.position(), 0);
        }
    }
}
