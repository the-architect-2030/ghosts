use ghosts_i2p_core::wire::{ByteCursor, ByteWriter, TruncatedInput, WireError};

macro_rules! integer_vectors {
    ($name:ident, $ty:ty, $read_be:ident, $read_le:ident, $write_be:ident, $write_le:ident,
     $value:expr, $be:expr, $le:expr) => {
        #[test]
        fn $name() {
            let be = $be;
            let le = $le;
            assert_eq!(ByteCursor::new(&be).$read_be(), Ok($value));
            assert_eq!(ByteCursor::new(&le).$read_le(), Ok($value));
            for read in [ByteCursor::$read_be, ByteCursor::$read_le] {
                assert_eq!(read(&mut ByteCursor::new(&[0; size_of::<$ty>()])), Ok(0));
                assert_eq!(
                    read(&mut ByteCursor::new(&[0xff; size_of::<$ty>()])),
                    Ok(<$ty>::MAX)
                );
            }
            let mut high_be = [0; size_of::<$ty>()];
            high_be[0] = 0x80;
            let mut high_le = high_be;
            high_le.reverse();
            assert_eq!(
                ByteCursor::new(&high_be).$read_be(),
                Ok(1 << (<$ty>::BITS - 1))
            );
            assert_eq!(
                ByteCursor::new(&high_le).$read_le(),
                Ok(1 << (<$ty>::BITS - 1))
            );

            for (value, expected_be, expected_le) in [
                (0, [0; size_of::<$ty>()], [0; size_of::<$ty>()]),
                (
                    <$ty>::MAX,
                    [0xff; size_of::<$ty>()],
                    [0xff; size_of::<$ty>()],
                ),
                (1 << (<$ty>::BITS - 1), high_be, high_le),
            ] {
                let mut buffer = [0; size_of::<$ty>()];
                let mut writer = ByteWriter::new(&mut buffer);
                writer.$write_be(value).unwrap();
                assert_eq!(writer.written(), expected_be);
                let mut writer = ByteWriter::new(&mut buffer);
                writer.$write_le(value).unwrap();
                assert_eq!(writer.written(), expected_le);
            }

            for (bytes, big_endian) in [(be, true), (le, false)] {
                let read = |cursor: &mut ByteCursor<'_>| {
                    if big_endian {
                        cursor.$read_be()
                    } else {
                        cursor.$read_le()
                    }
                };
                let write = |writer: &mut ByteWriter<'_>, value| {
                    if big_endian {
                        writer.$write_be(value)
                    } else {
                        writer.$write_le(value)
                    }
                };
                let mut unaligned = vec![0xaa];
                unaligned.extend_from_slice(&bytes);
                for available in 0..bytes.len() {
                    let mut cursor = ByteCursor::new(&unaligned[..1 + available]);
                    cursor.read_u8().unwrap();
                    assert_eq!(
                        read(&mut cursor),
                        Err(TruncatedInput {
                            offset: 1,
                            needed: bytes.len(),
                            remaining: available,
                        })
                    );
                    assert_eq!(cursor.position(), 1);
                }
                let mut cursor = ByteCursor::new(&unaligned);
                cursor.read_u8().unwrap();
                assert_eq!(read(&mut cursor), Ok($value));
                assert!(cursor.finish().is_ok());

                for available in 0..bytes.len() {
                    let mut buffer = vec![0xcc; available + 1];
                    {
                        let mut writer = ByteWriter::new(&mut buffer);
                        writer.write_u8(0xaa).unwrap();
                        assert_eq!(
                            write(&mut writer, $value),
                            Err(WireError::OutputTooSmall {
                                offset: 1,
                                needed: bytes.len(),
                                remaining: available,
                            })
                        );
                        assert_eq!(writer.position(), 1);
                        assert_eq!(writer.written(), &[0xaa]);
                    }
                    assert_eq!(buffer[0], 0xaa);
                    assert!(buffer[1..].iter().all(|byte| *byte == 0xcc));
                }
                let mut buffer = [0; size_of::<$ty>()];
                let mut writer = ByteWriter::new(&mut buffer);
                write(&mut writer, $value).unwrap();
                assert_eq!(writer.written(), bytes);
                assert_eq!(writer.remaining(), 0);
            }
        }
    };
}

integer_vectors!(
    u16_vectors,
    u16,
    read_u16_be,
    read_u16_le,
    write_u16_be,
    write_u16_le,
    0x1234,
    [0x12, 0x34],
    [0x34, 0x12]
);
integer_vectors!(
    u32_vectors,
    u32,
    read_u32_be,
    read_u32_le,
    write_u32_be,
    write_u32_le,
    0x12345678,
    [0x12, 0x34, 0x56, 0x78],
    [0x78, 0x56, 0x34, 0x12]
);
integer_vectors!(
    u64_vectors,
    u64,
    read_u64_be,
    read_u64_le,
    write_u64_be,
    write_u64_le,
    0x0123456789abcdef,
    [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef],
    [0xef, 0xcd, 0xab, 0x89, 0x67, 0x45, 0x23, 0x01]
);

#[test]
fn exhaustive_u16_bytes_match_an_independent_shift_oracle() {
    for value in u16::MIN..=u16::MAX {
        let be = [(value >> 8) as u8, (value & 0xff) as u8];
        let le = [be[1], be[0]];
        assert_eq!(ByteCursor::new(&be).read_u16_be(), Ok(value));
        assert_eq!(ByteCursor::new(&le).read_u16_le(), Ok(value));
        let mut output = [0; 4];
        let mut writer = ByteWriter::new(&mut output);
        writer.write_u16_be(value).unwrap();
        writer.write_u16_le(value).unwrap();
        assert_eq!(writer.written(), &[be[0], be[1], le[0], le[1]]);
    }
}

#[test]
fn writer_empty_zero_length_and_failed_writes_preserve_bytes() {
    let mut empty = [];
    let mut writer = ByteWriter::new(&mut empty);
    assert_eq!(writer.write_bytes(&[]), Ok(()));
    assert!(writer.write_u8(1).is_err());
    assert_eq!(writer.position(), 0);
    assert!(writer.written().is_empty());

    let mut buffer = [0xcc; 4];
    {
        let mut writer = ByteWriter::new(&mut buffer);
        writer.write_u8(0x12).unwrap();
        assert!(writer.write_bytes(&[1, 2, 3, 4]).is_err());
        assert_eq!(writer.position(), 1);
        writer.write_bytes(&[]).unwrap();
        assert_eq!(
            format!("{writer:?}"),
            "ByteWriter { position: 1, remaining: 3, .. }"
        );
        writer.write_bytes(&[0x34, 0x56, 0x78]).unwrap();
        writer.write_bytes(&[]).unwrap();
        assert_eq!(writer.written(), &[0x12, 0x34, 0x56, 0x78]);
    }
    assert_eq!(buffer, [0x12, 0x34, 0x56, 0x78]);
}

#[test]
fn raw_writer_failure_never_changes_any_small_buffer() {
    let input = [0x12, 0x34, 0x56, 0x78];
    for capacity in 0..=8 {
        for used in 0..=capacity {
            for length in 0..=input.len() {
                let mut buffer = vec![0xcc; capacity];
                let mut expected = buffer.clone();
                expected[..used].fill(0xaa);
                {
                    let mut writer = ByteWriter::new(&mut buffer);
                    writer.write_bytes(&vec![0xaa; used]).unwrap();
                    let result = writer.write_bytes(&input[..length]);
                    if length <= capacity - used {
                        assert!(result.is_ok());
                        expected[used..used + length].copy_from_slice(&input[..length]);
                        assert_eq!(writer.position(), used + length);
                    } else {
                        assert_eq!(
                            result,
                            Err(WireError::OutputTooSmall {
                                offset: used,
                                needed: length,
                                remaining: capacity - used,
                            })
                        );
                        assert_eq!(writer.position(), used);
                    }
                }
                assert_eq!(buffer, expected);
            }
        }
    }
}

#[test]
fn every_u32_and_u64_bit_position_matches_shift_based_byte_oracles() {
    for bit in 0..64 {
        let value = 1u64 << bit;
        let be: [u8; 8] = std::array::from_fn(|index| (value >> (56 - 8 * index)) as u8);
        let le: [u8; 8] = std::array::from_fn(|index| (value >> (8 * index)) as u8);
        assert_eq!(ByteCursor::new(&be).read_u64_be(), Ok(value));
        assert_eq!(ByteCursor::new(&le).read_u64_le(), Ok(value));
        let mut output = [0; 16];
        let mut writer = ByteWriter::new(&mut output);
        writer.write_u64_be(value).unwrap();
        writer.write_u64_le(value).unwrap();
        assert_eq!(&writer.written()[..8], be);
        assert_eq!(&writer.written()[8..], le);
        if bit < 32 {
            let value = value as u32;
            let be: [u8; 4] = std::array::from_fn(|index| (value >> (24 - 8 * index)) as u8);
            let le: [u8; 4] = std::array::from_fn(|index| (value >> (8 * index)) as u8);
            assert_eq!(ByteCursor::new(&be).read_u32_be(), Ok(value));
            assert_eq!(ByteCursor::new(&le).read_u32_le(), Ok(value));
            let mut output = [0; 8];
            let mut writer = ByteWriter::new(&mut output);
            writer.write_u32_be(value).unwrap();
            writer.write_u32_le(value).unwrap();
            assert_eq!(&writer.written()[..4], be);
            assert_eq!(&writer.written()[4..], le);
        }
    }
}
