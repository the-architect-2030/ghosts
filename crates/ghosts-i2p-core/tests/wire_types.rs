use ghosts_i2p_core::wire::{
    ByteCursor, DestinationHash, FixedBytes, Hash32, MessageId, RouterHash, TunnelId, WireError,
};
use std::collections::{BTreeSet, HashSet};

#[test]
fn fixed_values_enforce_exact_lengths_including_empty_arrays() {
    for length in 0..=40 {
        let bytes = vec![0x12; length];
        let result = Hash32::try_from(bytes.as_slice());
        if length == 32 {
            assert_eq!(result.unwrap().into_bytes(), [0x12; 32]);
            assert!(RouterHash::try_from(bytes.as_slice()).is_ok());
            assert!(DestinationHash::try_from(bytes.as_slice()).is_ok());
        } else {
            let error = WireError::InvalidLength {
                expected: 32,
                actual: length,
            };
            assert_eq!(result, Err(error));
            assert_eq!(RouterHash::try_from(bytes.as_slice()), Err(error));
            assert_eq!(DestinationHash::try_from(bytes.as_slice()), Err(error));
        }
    }
    assert_eq!(FixedBytes::<0>::try_from(&[][..]).unwrap().into_bytes(), []);
    assert!(FixedBytes::<0>::from_bytes([]).is_zero());
}

#[test]
fn fixed_bytes_have_lexicographic_order_and_collection_support() {
    let a = FixedBytes::from_bytes([0, 0xff]);
    let b = FixedBytes::from_bytes([1, 0]);
    assert!(a < b);
    assert_eq!(
        BTreeSet::from([b, a]).into_iter().collect::<Vec<_>>(),
        [a, b]
    );
    assert_eq!(HashSet::from([a, b, a]).len(), 2);
    assert_eq!(a.as_ref(), &[0, 0xff]);
    assert_eq!(FixedBytes::<2>::LEN, 2);
    assert_eq!(Hash32::LEN, 32);
    assert_eq!(RouterHash::LEN, 32);
    assert_eq!(DestinationHash::LEN, 32);
}

#[test]
fn msb_first_bits_match_tag_semantics_with_checked_out_of_range_access() {
    let bytes = FixedBytes::from_bytes([0x81, 0x42]);
    let expected = [
        true, false, false, false, false, false, false, true, false, true, false, false, false,
        false, true, false,
    ];
    for (index, value) in expected.into_iter().enumerate() {
        assert_eq!(bytes.bit(index), Some(value));
    }
    for index in [16, 17, usize::MAX] {
        assert_eq!(bytes.bit(index), None);
    }
    assert_eq!(FixedBytes::<0>::from_bytes([]).bit(0), None);
    assert!(Hash32::filled(0).is_zero());
    assert!(!Hash32::filled(0x80).is_zero());
}

#[test]
fn fixed_array_reads_fail_at_every_truncation_and_support_zero_size() {
    let input = [0x12; 32];
    for length in 0..32 {
        let mut cursor = ByteCursor::new(&input[..length]);
        assert!(cursor.read_fixed::<32>().is_err());
        assert_eq!(cursor.position(), 0);
        assert_eq!(cursor.read_array::<0>(), Ok([]));
        assert_eq!(cursor.position(), 0);
    }
    let mut cursor = ByteCursor::new(&input);
    let hash: Hash32 = cursor.read_fixed().unwrap();
    assert_eq!(hash.as_bytes(), &input);
    assert!(cursor.finish().is_ok());
}

#[test]
fn domain_types_preserve_bytes_and_integer_ids_preserve_wire_values() {
    let router = RouterHash::from_bytes([0x12; 32]);
    let destination = DestinationHash::from_bytes([0x34; 32]);
    assert_eq!(router.into_bytes(), [0x12; 32]);
    assert_eq!(destination.into_bytes(), [0x34; 32]);
    assert_eq!(router.as_ref(), &[0x12; 32]);
    assert_eq!(destination.as_bytes(), &[0x34; 32]);
    for value in [0, 1, 0x80000000, u32::MAX] {
        assert_eq!(TunnelId::new(value).value(), value);
        assert_eq!(MessageId::new(value).value(), value);
    }
}

#[test]
fn public_hash_debug_omits_linkable_bytes() {
    assert_eq!(
        format!("{:?}", Hash32::filled(0x12)),
        "FixedBytes { length: 32, .. }"
    );
    assert_eq!(
        format!("{:?}", RouterHash::from_bytes([0x12; 32])),
        "RouterHash { length: 32, .. }"
    );
    assert_eq!(
        format!("{:?}", DestinationHash::from_bytes([0x34; 32])),
        "DestinationHash { length: 32, .. }"
    );
}
