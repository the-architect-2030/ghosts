#[path = "support/base64_vectors.rs"]
mod vectors;
use ghosts_i2p_core::encoding::*;
use ghosts_i2p_core::wire::DestinationHash;

const LIMITS: Limits = Limits {
    input: 4096,
    output: 4096,
};

#[test]
fn all_base64_literals_are_encoded_and_decoded_by_the_production_codec() {
    for vector in vectors::VALID {
        let mut output = [0xcc; 128];
        let size = base64_encode(vector.bytes, &mut output, LIMITS).unwrap();
        assert_eq!(
            &output[..size],
            vector.encoded.as_bytes(),
            "{}",
            vector.name
        );
        assert!(output[size..].iter().all(|byte| *byte == 0xcc));
        output.fill(0xcc);
        assert_eq!(
            base64_decoded_len(vector.encoded.as_bytes(), LIMITS),
            Ok(vector.bytes.len())
        );
        let size = base64_decode(vector.encoded.as_bytes(), &mut output, LIMITS).unwrap();
        assert_eq!(&output[..size], vector.bytes, "{}", vector.name);
        assert!(output[size..].iter().all(|byte| *byte == 0xcc));
    }
}

#[test]
fn all_rejection_literals_fail_without_writing_a_prefix() {
    for vector in vectors::REJECTED {
        let mut output = [0xcc; 128];
        assert!(
            base64_decoded_len(vector.input, LIMITS).is_err(),
            "{:?}",
            vector.reason
        );
        assert!(
            base64_decode(vector.input, &mut output, LIMITS).is_err(),
            "{:?}",
            vector.reason
        );
        assert_eq!(output, [0xcc; 128]);
    }
}

#[test]
fn size_helpers_cover_usize_edges_without_allocations() {
    for (input, expected) in vectors::ENCODED_SIZES {
        assert_eq!(base64_encoded_len(*input).ok(), *expected);
    }
    for length in (0..1024).chain([usize::MAX, usize::MAX - 1, usize::MAX / 8 * 5]) {
        let expected = usize::try_from((length as u128 * 8).div_ceil(5)).ok();
        assert_eq!(base32_encoded_len(length).ok(), expected);
    }
}

#[test]
fn base32_literals_are_lowercase_unpadded_and_canonical() {
    for (plain, encoded) in [
        ("", ""),
        ("f", "my"),
        ("fo", "mzxq"),
        ("foo", "mzxw6"),
        ("foob", "mzxw6yq"),
        ("fooba", "mzxw6ytb"),
        ("foobar", "mzxw6ytboi"),
    ] {
        let mut output = [0xcc; 32];
        let size = base32_encode(plain.as_bytes(), &mut output, LIMITS).unwrap();
        assert_eq!(&output[..size], encoded.as_bytes());
        assert!(output[size..].iter().all(|byte| *byte == 0xcc));
        output.fill(0xcc);
        assert_eq!(
            base32_decoded_len(encoded.as_bytes(), LIMITS),
            Ok(plain.len())
        );
        let size = base32_decode(encoded.as_bytes(), &mut output, LIMITS).unwrap();
        assert_eq!(&output[..size], plain.as_bytes());
        assert!(output[size..].iter().all(|byte| *byte == 0xcc));
    }
    for invalid in [
        b"MZ".as_slice(),
        b"a",
        b"aaa",
        b"aaaaaa",
        b"mz",
        b"mzxw7",
        b"my======",
        b"m ",
        b"\xffa",
    ] {
        let mut output = [0xcc; 32];
        assert!(base32_decode(invalid, &mut output, LIMITS).is_err());
        assert_eq!(output, [0xcc; 32]);
    }
}

#[test]
fn every_small_capacity_failure_and_policy_limit_is_atomic() {
    for vector in vectors::VALID {
        for capacity in 0..vector.encoded.len() {
            let mut output = vec![0xcc; capacity];
            assert_eq!(
                base64_encode(vector.bytes, &mut output, LIMITS),
                Err(EncodingError::OutputTooSmall)
            );
            assert!(output.iter().all(|byte| *byte == 0xcc));
        }
        for capacity in 0..vector.bytes.len() {
            let mut output = vec![0xcc; capacity];
            assert_eq!(
                base64_decode(vector.encoded.as_bytes(), &mut output, LIMITS),
                Err(EncodingError::OutputTooSmall)
            );
            assert!(output.iter().all(|byte| *byte == 0xcc));
        }
    }
    let codecs = [base64_encode, base32_encode, base64_decode, base32_decode];
    for (index, codec) in codecs.into_iter().enumerate() {
        let input: &[u8] = if index < 2 {
            b"foo".as_slice()
        } else if index == 2 {
            b"Zm9v"
        } else {
            b"mzxw6"
        };
        let mut output = [0xcc; 32];
        assert_eq!(
            codec(
                input,
                &mut output,
                Limits {
                    input: 0,
                    output: 32
                }
            ),
            Err(EncodingError::InputLimit)
        );
        assert_eq!(
            codec(
                input,
                &mut output,
                Limits {
                    input: 32,
                    output: 0
                }
            ),
            Err(EncodingError::OutputLimit)
        );
        assert_eq!(output, [0xcc; 32]);
        for capacity in 0..3 {
            assert_eq!(
                codec(input, &mut output[..capacity], LIMITS),
                Err(EncodingError::OutputTooSmall)
            );
            assert_eq!(output, [0xcc; 32]);
        }
        assert_eq!(
            codec(
                b"",
                &mut [],
                Limits {
                    input: 0,
                    output: 0
                }
            ),
            Ok(0)
        );
    }
}

#[test]
fn exhaustive_two_byte_base64_matches_independent_sextet_indices() {
    for number in 0..=u16::MAX {
        let input = [(number >> 8) as u8, number as u8];
        let expected = [
            vectors::ALPHABET[(number >> 10) as usize],
            vectors::ALPHABET[((number >> 4) & 63) as usize],
            vectors::ALPHABET[((number & 15) << 2) as usize],
            b'=',
        ];
        let mut encoded = [0; 4];
        base64_encode(&input, &mut encoded, LIMITS).unwrap();
        assert_eq!(encoded, expected);
        let mut decoded = [0; 2];
        base64_decode(&expected, &mut decoded, LIMITS).unwrap();
        assert_eq!(decoded, input);
    }
}

#[test]
fn all_byte_mutations_either_reject_atomically_or_preserve_canonical_text() {
    for offset in 0..4 {
        for byte in 0..=u8::MAX {
            let mut input = *b"Zm9v";
            input[offset] = byte;
            let mut output = [0xcc; 3];
            match base64_decode(&input, &mut output, LIMITS) {
                Ok(size) => {
                    let mut canonical = [0; 4];
                    let encoded = base64_encode(&output[..size], &mut canonical, LIMITS).unwrap();
                    assert_eq!(&canonical[..encoded], input);
                }
                Err(_) => assert_eq!(output, [0xcc; 3]),
            }
        }
    }
}

#[test]
fn classic_destination_hosts_are_bounded_and_domain_typed() {
    let hash = DestinationHash::from_bytes([0; 32]);
    let mut expected = [b'a'; 60];
    expected[52..].copy_from_slice(b".b32.i2p");
    let mut output = [0xcc; 64];
    assert_eq!(format_destination(&hash, &mut output, LIMITS), Ok(60));
    assert_eq!(&output[..60], expected);
    assert_eq!(&output[60..], &[0xcc; 4]);
    assert_eq!(parse_destination(&expected), Ok(hash));
    expected[51] = b'b';
    assert!(parse_destination(&expected).is_err());
    for length in 0..60 {
        output.fill(0xcc);
        assert!(format_destination(&hash, &mut output[..length], LIMITS).is_err());
        assert_eq!(output, [0xcc; 64]);
        assert!(parse_destination(&expected[..length]).is_err());
    }
}

#[test]
fn base32_all_byte_values_lengths_and_capacity_boundaries_are_covered() {
    for byte in 0..=u8::MAX {
        let expected = [
            b"abcdefghijklmnopqrstuvwxyz234567"[(byte >> 3) as usize],
            b"abcdefghijklmnopqrstuvwxyz234567"[((byte & 7) << 2) as usize],
        ];
        let mut output = [0; 2];
        assert_eq!(base32_encode(&[byte], &mut output, LIMITS), Ok(2));
        assert_eq!(output, expected);
        let mut decoded = [0; 1];
        base32_decode(&expected, &mut decoded, LIMITS).unwrap();
        assert_eq!(decoded, [byte]);
    }
    for length in 0..=32 {
        let input: Vec<_> = (0..length).map(|value| value as u8).collect();
        let size = base32_encoded_len(length).unwrap();
        let mut encoded = vec![0; size];
        base32_encode(&input, &mut encoded, LIMITS).unwrap();
        for capacity in 0..size {
            let mut small = vec![0xcc; capacity];
            assert_eq!(
                base32_encode(&input, &mut small, LIMITS),
                Err(EncodingError::OutputTooSmall)
            );
            assert!(small.iter().all(|byte| *byte == 0xcc));
        }
        for capacity in 0..length {
            let mut small = vec![0xcc; capacity];
            assert_eq!(
                base32_decode(&encoded, &mut small, LIMITS),
                Err(EncodingError::OutputTooSmall)
            );
            assert!(small.iter().all(|byte| *byte == 0xcc));
        }
        let mut decoded = vec![0; length];
        assert_eq!(base32_decode(&encoded, &mut decoded, LIMITS), Ok(length));
        assert_eq!(decoded, input);
    }
}
