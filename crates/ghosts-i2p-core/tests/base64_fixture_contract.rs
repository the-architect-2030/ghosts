//! D09 checks the fixture data itself, not a production codec. D10/D11 must
//! separately run encoder/decoder acceptance tests against these literal vectors.

#[path = "support/base64_vectors.rs"]
mod vectors;

use vectors::{ALPHABET, ENCODED_SIZES, REJECTED, RejectReason, VALID};

fn sextet(symbol: u8) -> u8 {
    ALPHABET
        .iter()
        .position(|byte| *byte == symbol)
        .expect("fixture alphabet") as u8
}

#[test]
fn alphabet_is_unique_and_is_neither_standard_nor_base64url() {
    assert_eq!(&ALPHABET[..26], b"ABCDEFGHIJKLMNOPQRSTUVWXYZ");
    assert_eq!(&ALPHABET[26..52], b"abcdefghijklmnopqrstuvwxyz");
    assert_eq!(&ALPHABET[52..62], b"0123456789");
    assert_eq!(&ALPHABET[62..], b"-~");
    for (index, byte) in ALPHABET.iter().enumerate() {
        assert!(!ALPHABET[..index].contains(byte));
    }
    for invalid in b"+/=_ \r\n\t" {
        assert!(!ALPHABET.contains(invalid));
    }
}

#[test]
fn literal_pairs_match_independent_bit_sequences_and_canonical_padding() {
    for vector in VALID {
        let data = vector.encoded.trim_end_matches('=');
        let padding = vector.encoded.len() - data.len();
        let expected_padding = (3 - vector.bytes.len() % 3) % 3;
        assert_eq!(padding, expected_padding, "{}", vector.name);
        assert_eq!(vector.encoded.len() % 4, 0, "{}", vector.name);

        // Bit-sequence oracle: no production codec, three-byte accumulator or
        // generated expected text. Compare the literal string's sextet bits to
        // the literal input's octet bits, then require zero unused tail bits.
        let input_bits: Vec<_> = vector
            .bytes
            .iter()
            .flat_map(|byte| (0..8).rev().map(move |shift| (byte >> shift) & 1))
            .collect();
        let encoded_bits: Vec<_> = data
            .bytes()
            .flat_map(|byte| {
                let value = sextet(byte);
                (0..6).rev().map(move |shift| (value >> shift) & 1)
            })
            .collect();
        assert_eq!(data.len(), input_bits.len().div_ceil(6), "{}", vector.name);
        assert_eq!(
            &encoded_bits[..input_bits.len()],
            input_bits,
            "{}",
            vector.name
        );
        assert!(
            encoded_bits[input_bits.len()..].iter().all(|bit| *bit == 0),
            "{}",
            vector.name
        );
    }
}

#[test]
fn catalog_covers_required_lengths_all_sextets_and_baseline_regressions() {
    for length in 0..=6 {
        assert!(VALID.iter().any(|vector| vector.bytes.len() == length));
    }
    let all_indices = VALID
        .iter()
        .find(|vector| vector.name == "every sextet index in order")
        .unwrap();
    assert_eq!(all_indices.bytes.len(), 48);
    assert_eq!(all_indices.encoded.as_bytes(), ALPHABET);
    assert!(
        VALID
            .iter()
            .any(|vector| vector.bytes == b"test" && vector.encoded == "dGVzdA==")
    );
    assert!(REJECTED.iter().any(|vector| vector.input == b"dGVzdA="));
    assert!(REJECTED.iter().any(|vector| vector.input == b"dG/z.A=="));
    let names: std::collections::HashSet<_> = VALID.iter().map(|vector| vector.name).collect();
    assert_eq!(names.len(), VALID.len());
}

#[test]
fn rejected_alphabet_and_length_fixtures_contain_the_documented_fault() {
    for vector in REJECTED {
        match vector.reason {
            RejectReason::Alphabet => assert!(
                vector
                    .input
                    .iter()
                    .any(|byte| !ALPHABET.contains(byte) && *byte != b'=')
            ),
            RejectReason::Length => assert_ne!(vector.input.len() % 4, 0),
            _ => continue,
        }
    }
}

#[test]
fn rejected_padding_fixtures_have_excess_leading_or_interior_padding() {
    let cases: Vec<_> = REJECTED
        .iter()
        .filter(|vector| vector.reason == RejectReason::Padding)
        .collect();
    assert!(!cases.is_empty());
    for vector in cases {
        assert_eq!(vector.input.len() % 4, 0);
        let first = vector.input.iter().position(|byte| *byte == b'=').unwrap();
        let padding = vector.input.iter().filter(|byte| **byte == b'=').count();
        assert!(
            first == 0 || padding > 2 || vector.input[first..].iter().any(|byte| *byte != b'=')
        );
    }
}

#[test]
fn noncanonical_fixtures_have_nonzero_unused_tail_bits() {
    let cases: Vec<_> = REJECTED
        .iter()
        .filter(|vector| vector.reason == RejectReason::NonZeroTrailingBits)
        .collect();
    assert!(!cases.is_empty());
    for vector in cases {
        match vector.input {
            [_, second, b'=', b'='] => assert_ne!(sextet(*second) & 0x0f, 0),
            [_, _, third, b'='] => assert_ne!(sextet(*third) & 0x03, 0),
            _ => panic!("noncanonical fixture must have a valid padded quartet shape"),
        }
    }
}

#[test]
fn size_fixtures_match_wide_integer_math_without_allocating_payloads() {
    for (input_size, expected) in ENCODED_SIZES {
        let wide_size = (*input_size as u128).div_ceil(3) * 4;
        assert_eq!(*expected, usize::try_from(wide_size).ok());
    }
}
