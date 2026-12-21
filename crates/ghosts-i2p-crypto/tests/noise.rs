//! Transcript tests for the M09 Noise `SymmetricState`.
//!
//! The protocol-name/handshake-hash constants are the pinned i2pd
//! `InitNoiseNState`/`XK`/`XK1`/`IK` values; independent HKDF/SHA recomputation in
//! the tests cross-checks the key/hash evolution rather than trusting a round trip.

use ghosts_i2p_crypto::noise::{self, NoiseError, SymmetricState};
use ghosts_i2p_crypto::symmetric::{chacha, hash, kdf, nonce};

const NAME_N: &[u8] = b"Noise_N_25519_ChaChaPoly_SHA256";
const NAME_XK_NTCP2: &[u8] = b"Noise_XKaesobfse+hs2+hs3_25519_ChaChaPoly_SHA256";
const NAME_XK_SSU2: &[u8] = b"Noise_XKchaobfse+hs1+hs2+hs3_25519_ChaChaPoly_SHA256";
const NAME_IK: &[u8] = b"Noise_IKelg2+hs2_25519_ChaChaPoly_SHA256";

const HH_N: [u8; 32] = [
    0x69, 0x4d, 0x52, 0x44, 0x5a, 0x27, 0xd9, 0xad, 0xfa, 0xd2, 0x9c, 0x76, 0x32, 0x39, 0x5d, 0xc1,
    0xe4, 0x35, 0x4c, 0x69, 0xb4, 0xf9, 0x2e, 0xac, 0x8a, 0x1e, 0xe4, 0x6a, 0x9e, 0xd2, 0x15, 0x54,
];
const HASH_XK_NTCP2: [u8; 32] = [
    0x72, 0xe8, 0x42, 0xc5, 0x45, 0xe1, 0x80, 0x80, 0xd3, 0x9c, 0x44, 0x93, 0xbb, 0x91, 0xd7, 0xed,
    0xf2, 0x28, 0x98, 0x17, 0x71, 0x21, 0x8c, 0x1f, 0x62, 0x4e, 0x20, 0x6f, 0x28, 0xd3, 0x2f, 0x71,
];
const HH_XK_NTCP2: [u8; 32] = [
    0x49, 0xff, 0x48, 0x3f, 0xc4, 0x04, 0xb9, 0xb2, 0x6b, 0x11, 0x94, 0x36, 0x72, 0xff, 0x05, 0xb5,
    0x61, 0x27, 0x03, 0x31, 0xba, 0x89, 0xb8, 0xfc, 0x33, 0x15, 0x93, 0x87, 0x57, 0xdd, 0x3d, 0x1e,
];
const HASH_XK_SSU2: [u8; 32] = [
    0xb1, 0x37, 0x22, 0x81, 0x74, 0x23, 0xa8, 0xfd, 0xf4, 0x2d, 0xf2, 0xe6, 0x0e, 0xd1, 0xed, 0xf4,
    0x1b, 0x93, 0x07, 0x1d, 0xb1, 0xec, 0x24, 0xa3, 0x67, 0xf7, 0x84, 0xec, 0x27, 0x0d, 0x81, 0x32,
];
const HH_XK_SSU2: [u8; 32] = [
    0xdc, 0x85, 0xe6, 0xaf, 0x7b, 0x02, 0x65, 0x0c, 0xf1, 0xf9, 0x0d, 0x71, 0xfb, 0xc6, 0xd4, 0x53,
    0xa7, 0xcf, 0x6d, 0xbf, 0xbd, 0x52, 0x5e, 0xa5, 0xb5, 0x79, 0x1c, 0x47, 0xb3, 0x5e, 0xbc, 0x33,
];
const HASH_IK: [u8; 32] = [
    0x4c, 0xaf, 0x11, 0xef, 0x2c, 0x8e, 0x36, 0x56, 0x4c, 0x53, 0xe8, 0x88, 0x85, 0x06, 0x4d, 0xba,
    0xac, 0xbe, 0x00, 0x54, 0xad, 0x17, 0x8f, 0x80, 0x79, 0xa6, 0x46, 0x82, 0x7e, 0x6e, 0xe4, 0x0c,
];
const HH_IK: [u8; 32] = [
    0x9c, 0xcf, 0x85, 0x2c, 0xc9, 0x3b, 0xb9, 0x50, 0x44, 0x41, 0xe9, 0x50, 0xe0, 0x1d, 0x52, 0x32,
    0x2e, 0x0d, 0x47, 0xad, 0xd1, 0xe9, 0xa5, 0x55, 0xf7, 0x55, 0xb5, 0x69, 0xae, 0x18, 0x3b, 0x5c,
];

fn padded_name(name: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[..name.len()].copy_from_slice(name);
    out
}

fn hash_after_prologue(name: &[u8]) -> [u8; 32] {
    let mut state = SymmetricState::initialize_symmetric(name);
    if name.len() <= 32 {
        assert_eq!(state.chaining_key(), padded_name(name));
        assert_eq!(state.handshake_hash(), padded_name(name));
    } else {
        assert_eq!(state.chaining_key(), hash::sha256(name));
        assert_eq!(state.handshake_hash(), hash::sha256(name));
    }
    state.mix_hash(&[]);
    state.handshake_hash()
}

#[test]
fn protocol_name_constants_match_the_pinned_reference() {
    assert_eq!(hash_after_prologue(NAME_N), HH_N);
    assert_eq!(hash::sha256(NAME_XK_NTCP2), HASH_XK_NTCP2);
    assert_eq!(hash_after_prologue(NAME_XK_NTCP2), HH_XK_NTCP2);
    assert_eq!(hash::sha256(NAME_XK_SSU2), HASH_XK_SSU2);
    assert_eq!(hash_after_prologue(NAME_XK_SSU2), HH_XK_SSU2);
    assert_eq!(hash::sha256(NAME_IK), HASH_IK);
    assert_eq!(hash_after_prologue(NAME_IK), HH_IK);
}

#[test]
fn initializers_mix_the_responder_static_key() {
    let responder = [0x5au8; 32];
    let state = noise::init_noise_n(&responder);
    assert_eq!(
        state.handshake_hash(),
        hash::sha256_parts(&[&HH_N, &responder])
    );
    assert_eq!(state.chaining_key(), padded_name(NAME_N));
    assert!(!state.has_key());
    assert_eq!(state.nonce(), 0);

    let state = noise::init_noise_xk_ntcp2(&responder);
    assert_eq!(state.chaining_key(), HASH_XK_NTCP2);
    assert_eq!(
        state.handshake_hash(),
        hash::sha256_parts(&[&HH_XK_NTCP2, &responder])
    );

    assert_eq!(
        noise::init_noise_xk_ssu2(&responder).chaining_key(),
        HASH_XK_SSU2
    );
    assert_eq!(
        noise::init_noise_ik_ratchet(&responder).chaining_key(),
        HASH_IK
    );
}

#[test]
fn mix_key_matches_independent_hkdf() {
    let responder = [0x11u8; 32];
    let mut state = noise::init_noise_n(&responder);
    let ck_before = state.chaining_key();
    let handshake_hash = state.handshake_hash();
    let ikm = [0x22u8; 32];

    state.mix_key(&ikm);

    let mut expected = [0u8; 64];
    kdf::hkdf_sha256(&ck_before, &ikm, &[], &mut expected).unwrap();
    assert_eq!(state.chaining_key(), expected[..32]);
    assert!(state.has_key());
    assert_eq!(state.nonce(), 0);

    // The derived key is the second HKDF output: prove it by decrypting directly.
    let key: &[u8; 32] = expected[32..].try_into().unwrap();
    let plaintext = b"transcript payload";
    let ciphertext = state.encrypt_and_hash(plaintext).unwrap();
    let decrypted =
        chacha::aead_decrypt(key, &nonce::noise_nonce(0), &handshake_hash, &ciphertext).unwrap();
    assert_eq!(decrypted, plaintext);
    assert_eq!(state.nonce(), 1);
    assert_eq!(
        state.handshake_hash(),
        hash::sha256_parts(&[&handshake_hash, &ciphertext])
    );
}

#[test]
fn pre_key_encrypt_hashes_without_ciphertext() {
    let responder = [0x01u8; 32];
    let mut state = noise::init_noise_n(&responder);
    let before = state.handshake_hash();
    let output = state.encrypt_and_hash(b"cleartext").unwrap();
    assert_eq!(output, b"cleartext");
    assert_eq!(
        state.handshake_hash(),
        hash::sha256_parts(&[&before, b"cleartext"])
    );
    assert!(!state.has_key());
}

#[test]
fn mix_key_and_hash_derives_three_outputs() {
    let responder = [0x33u8; 32];
    let mut state = noise::init_noise_n(&responder);
    let ck_before = state.chaining_key();
    let ikm = b"psk";
    state.mix_key_and_hash(ikm);

    let mut expected = [0u8; 96];
    kdf::hkdf_sha256(&ck_before, ikm, &[], &mut expected).unwrap();
    assert_eq!(state.chaining_key(), expected[..32]);
    assert!(state.has_key());
    assert_eq!(state.nonce(), 0);
}

#[test]
fn two_states_agree_and_split_matches_hkdf() {
    let responder = [0x77u8; 32];
    let ikm = [0x88u8; 32];
    let mut initiator = noise::init_noise_n(&responder);
    let mut responder_state = noise::init_noise_n(&responder);
    assert_eq!(initiator.handshake_hash(), responder_state.handshake_hash());

    initiator.mix_key(&ikm);
    responder_state.mix_key(&ikm);
    let message = b"hello noise";
    let ciphertext = initiator.encrypt_and_hash(message).unwrap();
    assert_eq!(
        responder_state.decrypt_and_hash(&ciphertext).unwrap(),
        message
    );
    assert_eq!(initiator.handshake_hash(), responder_state.handshake_hash());
    assert_eq!(initiator.split(), responder_state.split());

    let (first, second) = initiator.split();
    let mut expected = [0u8; 64];
    kdf::hkdf_sha256(&initiator.chaining_key(), &[], &[], &mut expected).unwrap();
    assert_eq!(first, expected[..32]);
    assert_eq!(second, expected[32..]);
}

#[test]
fn tampered_ciphertext_is_rejected() {
    let responder = [0x99u8; 32];
    let ikm = [0xaau8; 32];
    let mut sender = noise::init_noise_n(&responder);
    sender.mix_key(&ikm);
    let ciphertext = sender.encrypt_and_hash(b"authenticated").unwrap();

    let mut receiver = noise::init_noise_n(&responder);
    receiver.mix_key(&ikm);
    let mut tampered = ciphertext.clone();
    tampered[0] ^= 1;
    assert_eq!(
        receiver.decrypt_and_hash(&tampered),
        Err(NoiseError::InvalidTag)
    );

    // A clean receiver still verifies the true ciphertext.
    let mut receiver = noise::init_noise_n(&responder);
    receiver.mix_key(&ikm);
    assert_eq!(
        receiver.decrypt_and_hash(&ciphertext).unwrap(),
        b"authenticated"
    );
}

#[test]
fn nonce_advances_and_debug_hides_state() {
    let mut state = noise::init_noise_n(&[0u8; 32]);
    state.mix_key(&[0x01u8; 32]);
    for expected in 0..4u64 {
        assert_eq!(state.nonce(), expected);
        state.encrypt_and_hash(b"x").unwrap();
    }
    assert_eq!(state.nonce(), 4);

    let debug = format!("{state:?}");
    assert!(
        !debug.contains("0x"),
        "debug output must not leak key bytes"
    );
    assert!(debug.contains("has_key"));
}

fn hex32(text: &str) -> [u8; 32] {
    let bytes: Vec<u8> = (0..32)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    bytes.try_into().unwrap()
}

#[test]
fn post_quantum_initializers_match_pinned_reference() {
    use ghosts_i2p_crypto::ml_kem::MlKemVariant;
    let responder = [0x5au8; 32];
    let cases: [(&str, &str, MlKemVariant, MlKemVariant, &str, &str); 8] = [
        (
            "noise::init_noise_ik_ratchet_mlkem",
            "MlKem512",
            MlKemVariant::MlKem512,
            MlKemVariant::MlKem512,
            "b08fb1739266c990457fddc64e5540d80a379906922a78c4b1ef8606d0159f4d",
            "958df66c95cea9f742fcfa6271361ea7dc7ac07501cff9fc9fdb4c683a5349eb",
        ),
        (
            "noise::init_noise_ik_ratchet_mlkem",
            "MlKem768",
            MlKemVariant::MlKem768,
            MlKemVariant::MlKem768,
            "3603902df9a22a5ec93ddb8fa81bdb4bae9d939cdfafde554913fe98f84ad4bd",
            "154489bf30f0c9776610cbb1573fab68795739570ae7c0318aa296efbfa96abb",
        ),
        (
            "noise::init_noise_ik_ratchet_mlkem",
            "MlKem1024",
            MlKemVariant::MlKem1024,
            MlKemVariant::MlKem1024,
            "86a53644c612d571a12dd8b60a009f2c1aa87d22a4ff2bcd6134976da149eb4a",
            "420dc21c7b1861b74a043dae0fdcf271b9ba19bbbd5fd49c3f4b01ed6d131da2",
        ),
        (
            "noise::init_noise_xk_ntcp2_mlkem",
            "MlKem512",
            MlKemVariant::MlKem512,
            MlKemVariant::MlKem512,
            "f99f6c60ea06787f8dc23fa3e9f7c0a5347710c11d99e0e99ce3902b92320720",
            "6ac42cd831ebd30cdf902e67f46639ab85cfac0f77ba795861e956974499ade1",
        ),
        (
            "noise::init_noise_xk_ntcp2_mlkem",
            "MlKem768",
            MlKemVariant::MlKem768,
            MlKemVariant::MlKem768,
            "b9c3445611cc80ecca15de37a41ab6c6fb59db83eb1e9d7e2763a8a534ec53d1",
            "0bcd38afcfb7aaeb2573b84f748302948b53f542ce3f23dccc9ae9b021ab48ff",
        ),
        (
            "noise::init_noise_xk_ntcp2_mlkem",
            "MlKem1024",
            MlKemVariant::MlKem1024,
            MlKemVariant::MlKem1024,
            "97e68d27494150ea80548e7304453f6129bc078b140513be9a55b207a2da370c",
            "59501a598782655558099becab2a641df17bcae7b35d6da78c6e797eabf3573f",
        ),
        (
            "noise::init_noise_xk_ssu2_mlkem",
            "MlKem512",
            MlKemVariant::MlKem512,
            MlKemVariant::MlKem512,
            "1622454dbea3f77bcf5a0b60f856e054a67972742ab71adf39387d35f8904168",
            "b184af89b5d27fbda462be35a4c01777fb70c7392872cf744abf3cc5b86cafcf",
        ),
        (
            "noise::init_noise_xk_ssu2_mlkem",
            "MlKem768",
            MlKemVariant::MlKem768,
            MlKemVariant::MlKem768,
            "06458d7f4a0e53d37bdbbb747799a104c752000be0d12a83037be3d1db77f290",
            "d6ae2015445f61a5a7e287cf64e00ccc97ebea1c5dd08c26343206f55e28ad12",
        ),
    ];
    for (call, _label, variant, _v2, first, second) in cases {
        let first_bytes = hex32(first);
        let second_bytes = hex32(second);
        let state = if call.ends_with("ik_ratchet_mlkem") {
            noise::init_noise_ik_ratchet_mlkem(variant, &responder)
        } else if call.ends_with("ntcp2_mlkem") {
            noise::init_noise_xk_ntcp2_mlkem(variant, &responder)
        } else {
            noise::init_noise_xk_ssu2_mlkem(variant, &responder).unwrap()
        };
        assert_eq!(state.chaining_key(), first_bytes, "{call} {variant:?}");
        assert_eq!(
            state.handshake_hash(),
            hash::sha256_parts(&[&second_bytes, &responder]),
            "{call} {variant:?}"
        );
    }
    assert!(noise::init_noise_xk_ssu2_mlkem(MlKemVariant::MlKem1024, &responder).is_none());
}
