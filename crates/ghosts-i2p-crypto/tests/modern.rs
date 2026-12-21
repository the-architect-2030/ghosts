//! Known-answer and misuse tests for the M10 modern keys.
//!
//! Vectors are RFC 7748 (X25519) and RFC 8032 (Ed25519). Entropy tests only use
//! the OS source and assert observable properties, never a fixed value.

use ghosts_i2p_crypto::modern::ed25519::{Ed25519Private, Ed25519Public};
use ghosts_i2p_crypto::modern::rng::{self, OsRandom};
use ghosts_i2p_crypto::modern::x25519::{X25519Private, X25519Public};

fn hex(input: &str) -> Vec<u8> {
    let cleaned: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    assert!(cleaned.len().is_multiple_of(2), "odd-length hex literal");
    (0..cleaned.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&cleaned[i..i + 2], 16).expect("valid hex"))
        .collect()
}

fn arr<const N: usize>(input: &str) -> [u8; N] {
    let bytes = hex(input);
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    out
}

#[test]
fn x25519_rfc7748_section_6_1() {
    let alice_private = X25519Private::from_bytes(&arr(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    ));
    let bob_private = X25519Private::from_bytes(&arr(
        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
    ));
    let alice_public = X25519Public::from_bytes(arr(
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
    ));
    let bob_public = X25519Public::from_bytes(arr(
        "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
    ));
    let shared: [u8; 32] = arr("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

    assert_eq!(alice_private.public_key(), alice_public);
    assert_eq!(bob_private.public_key(), bob_public);
    assert_eq!(
        alice_private
            .diffie_hellman(&bob_public)
            .unwrap()
            .as_bytes(),
        &shared
    );
    assert_eq!(
        bob_private
            .diffie_hellman(&alice_public)
            .unwrap()
            .as_bytes(),
        &shared
    );
}

#[test]
fn x25519_rfc7748_section_5_2() {
    let private = X25519Private::from_bytes(&arr(
        "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
    ));
    let peer = X25519Public::from_bytes(arr(
        "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
    ));
    let expected: [u8; 32] =
        arr("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
    assert_eq!(private.diffie_hellman(&peer).unwrap().as_bytes(), &expected);
}

#[test]
fn x25519_rejects_low_order_points() {
    let secret = X25519Private::from_bytes(&[0x42u8; 32]);
    assert!(
        secret
            .diffie_hellman(&X25519Public::from_bytes([0u8; 32]))
            .is_none()
    );

    let mut one = [0u8; 32];
    one[0] = 1;
    assert!(
        secret
            .diffie_hellman(&X25519Public::from_bytes(one))
            .is_none()
    );

    let mut round_trip = secret.public_key();
    assert_eq!(secret.public_key(), round_trip);
    round_trip = X25519Public::from_bytes(*round_trip.as_bytes());
    assert!(secret.diffie_hellman(&round_trip).is_some());
}

#[test]
fn x25519_generation_agrees_both_directions() {
    let alice = X25519Private::generate().unwrap();
    let bob = X25519Private::generate().unwrap();
    let shared_a = alice.diffie_hellman(&bob.public_key()).unwrap();
    let shared_b = bob.diffie_hellman(&alice.public_key()).unwrap();
    assert_eq!(shared_a.as_bytes(), shared_b.as_bytes());

    let debug = format!("{alice:?}");
    assert_eq!(debug, "X25519Private(..)");
    assert_eq!(format!("{shared_a:?}"), "X25519SharedSecret(..)");
}

#[test]
fn ed25519_rfc8032_test_1_empty_message() {
    let seed: [u8; 32] = arr("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    let expected_public: [u8; 32] =
        arr("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    let expected_signature: [u8; 64] = arr(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
         5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    );

    let key = Ed25519Private::from_seed(&seed);
    assert_eq!(key.public_key().as_bytes(), expected_public);
    assert_eq!(key.sign(b""), expected_signature);

    let public = Ed25519Public::from_bytes(&expected_public).unwrap();
    assert!(public.verify(b"", &expected_signature));
    assert!(public.verify_strict(b"", &expected_signature));
}

#[test]
fn ed25519_rfc8032_test_2_one_byte_message() {
    let seed: [u8; 32] = arr("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
    let expected_public: [u8; 32] =
        arr("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
    let expected_signature: [u8; 64] = arr(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
         085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    );

    let key = Ed25519Private::from_seed(&seed);
    assert_eq!(key.public_key().as_bytes(), expected_public);
    assert_eq!(key.sign(&[0x72]), expected_signature);

    let public = Ed25519Public::from_bytes(&expected_public).unwrap();
    assert!(public.verify(&[0x72], &expected_signature));
    assert!(public.verify_strict(&[0x72], &expected_signature));
}

#[test]
fn ed25519_rejects_bad_signature_message_and_key() {
    let seed: [u8; 32] = arr("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    let key = Ed25519Private::from_seed(&seed);
    let public = key.public_key();
    let signature = key.sign(b"message");

    let mut tampered = signature;
    tampered[0] ^= 0x01;
    assert!(!public.verify(b"message", &tampered));
    assert!(!public.verify(b"messagf", &signature));

    // y = 2 has no valid x (the decompression square root does not exist).
    let mut invalid = [0u8; 32];
    invalid[0] = 2;
    assert!(Ed25519Public::from_bytes(&invalid).is_err());
}

#[test]
fn small_order_key_parses_but_is_not_strictly_usable() {
    // The identity and other small-order points decompress, but strict
    // verification refuses to treat them as usable verification keys.
    let public = Ed25519Public::from_bytes(&[0u8; 32]).unwrap();
    let signature = [0u8; 64];
    assert!(!public.verify_strict(b"anything", &signature));
}

#[test]
fn os_entropy_fills_and_varies() {
    let first: [u8; 32] = rng::random_array().unwrap();
    let second: [u8; 32] = rng::random_array().unwrap();
    assert_ne!(first, second, "independent draws should differ");

    let handle = OsRandom::new();
    let mut buffer = [0u8; 16];
    handle.fill(&mut buffer).unwrap();
    let _: [u8; 8] = handle.array().unwrap();

    // The empty fill is a valid no-op, not a failure.
    rng::fill_random(&mut []).unwrap();
}

#[test]
fn generated_ed25519_key_signs_and_verifies() {
    let key = Ed25519Private::generate().unwrap();
    let public = key.public_key();
    let signature = key.sign(b"generated");
    assert!(public.verify(b"generated", &signature));
    assert!(public.verify_strict(b"generated", &signature));
    assert_eq!(public.as_bytes(), key.public_key().as_bytes());
}

#[test]
fn ed25519ph_rfc8032_vector_and_strict_verification() {
    use ghosts_i2p_crypto::modern::ed25519::Ed25519Private;
    let seed: [u8; 32] = std::array::from_fn(|i| {
        u8::from_str_radix(
            &"833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42"[2 * i..2 * i + 2],
            16,
        )
        .unwrap()
    });
    let private = Ed25519Private::from_seed(&seed);
    let signature = private.sign_ph(b"abc");
    let expected: [u8; 64] = std::array::from_fn(|i| {
        u8::from_str_radix(
            &"98a70222f0b8121aa9d30f813d683f809e462b469c7ff87639499bb94e6dae4131f85042463c2a355a2003d062adf5aaa10b8c61e636062aaad11c2a26083406"
                [2 * i..2 * i + 2],
            16,
        )
        .unwrap()
    });
    assert_eq!(signature, expected);
    let public = private.public_key();
    assert!(public.verify_ph(b"abc", &signature));
    assert!(public.verify_ph_strict(b"abc", &signature));
    assert!(!public.verify_ph(b"abd", &signature));
    let mut altered = signature;
    altered[0] ^= 1;
    assert!(!public.verify_ph_strict(b"abc", &altered));
}
