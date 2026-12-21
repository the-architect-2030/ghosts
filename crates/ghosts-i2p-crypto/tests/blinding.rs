//! Independent Python-derived RedDSA/blinding/b33 vectors (synthetic keys/data).
use ghosts_i2p_crypto::blinding::{BlindedPublicKey, Error, date_string};
use ghosts_i2p_crypto::modern::reddsa::{RedDsaPrivate, RedDsaPublic};

fn hex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}
fn arr<const N: usize>(text: &str) -> [u8; N] {
    hex(text).try_into().unwrap()
}

#[test]
fn reddsa_independent_signing_and_verification_vector() {
    let private = RedDsaPrivate::from_bytes(&arr(
        "c1d0a05c8aea45cd0bd241a63b7b08e531ff0e8e243f626f1c43f7b24fcb930d",
    ))
    .unwrap();
    let public_bytes: [u8; 32] =
        arr("18ee486fbb71a9923f5db41aea64166c064b1832ab89c40eb5101162457269bd");
    assert_eq!(*private.public_key().as_bytes(), public_bytes);
    let public = RedDsaPublic::from_bytes(&public_bytes).unwrap();
    let t: [u8; 80] = arr::<80>(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f",
    );
    let message = b"ghosts-i2p reddsa message";
    let expected: [u8; 64] = arr(
        "d8479c3847ac8f9c0930373e0bef5d0d6ffc6df8032afe8cf2a4cd6aeeefe6b9cfba96752360893d19258727b2c9ca07233d5f49bbc16ed73f4d662cf9695e0f",
    );
    let signature = private.sign_with_randomness(message, &t);
    assert_eq!(signature, expected);
    assert!(public.verify(message, &signature));
    assert!(!public.verify(b"ghosts-i2p reddsa messagf", &signature));
    let mut tampered = signature;
    tampered[0] ^= 1;
    assert!(!public.verify(message, &tampered));
    assert!(private.sign(message).unwrap().len() == 64);
    // Noncanonical/zero private scalar and identity public key rejected.
    assert!(RedDsaPrivate::from_bytes(&[0; 32]).is_err());
    assert!(RedDsaPrivate::from_bytes(&[0xff; 32]).is_err());
    assert!(RedDsaPublic::from_bytes(&[1; 32]).is_err());
    // Small-order identity point (y=1) rejected.
    let mut identity = [0u8; 32];
    identity[0] = 1;
    assert!(RedDsaPublic::from_bytes(&identity).is_err());
}

#[test]
fn blinding_date_credential_store_hash_and_b33_vectors() {
    let seed: [u8; 32] = arr("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
    let destination: [u8; 32] =
        arr("79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664");
    let key = BlindedPublicKey::new(destination, 7, false).unwrap();
    let date = *b"20261216";
    assert_eq!(
        key.blinded_public(&date).unwrap(),
        arr::<32>("b4884634ce8db4883d1d4bfa4710d36f1d4fe74580cb6c2f55a190b36cf93344")
    );
    let (private, public) = key.blind_private(&seed, &date).unwrap();
    assert_eq!(
        *private,
        arr::<32>("a5b8ef4bd5394b57e43fbd6f04eefe1943552480a0c82d25e123e68cf8ff5f0c")
    );
    assert_eq!(public, key.blinded_public(&date).unwrap());
    // The blinded private scalar signs as the blinded RedDSA key.
    let signer = RedDsaPrivate::from_bytes(&private).unwrap();
    assert_eq!(*signer.public_key().as_bytes(), public);
    let signature = signer.sign(b"blinded").unwrap();
    assert!(
        RedDsaPublic::from_bytes(&public)
            .unwrap()
            .verify(b"blinded", &signature)
    );
    assert_eq!(
        key.credential(),
        arr::<32>("3a92cd5be32797969f50f04665c201aede1bf76332c26eaa40b73805bfeb686b")
    );
    assert_eq!(
        key.subcredential(&public),
        arr::<32>("da3663fdbf0c9cf7fa8308f658abf91c3b38175e3be973dd25fd5245b52a50c3")
    );
    assert_eq!(
        key.store_hash(&date).unwrap(),
        arr::<32>("460f31c1a26a1c8f5d2706bbee83ae63288cd4754f95ee11056fb03e9bedd505")
    );
    let b33 = key.to_b33().unwrap();
    assert_eq!(
        b33,
        "corjg6nvkyxi7zsu7fahrmis5cuyxj4qd6ctvzuvx3l6by4rbowqjfte"
    );
    let parsed = BlindedPublicKey::from_b33(&b33).unwrap();
    assert_eq!(parsed, key);
    let client = BlindedPublicKey::new(destination, 7, true).unwrap();
    assert_eq!(
        client.to_b33().unwrap(),
        "c6rjg6nvkyxi7zsu7fahrmis5cuyxj4qd6ctvzuvx3l6by4rbowqjfte"
    );
    let two =
        BlindedPublicKey::from_b33("lgwbmaalpg2vmlup4zkpsqdywejorkmlu6ib7bj242k35v7a4oiqxlieszsa")
            .unwrap();
    assert_eq!(two, key);
    // Corrupt checksum and unsupported flag/sig type rejected.
    let mut bad = b33.into_bytes();
    bad[0] = if bad[0] == b'a' { b'b' } else { b'a' };
    assert!(BlindedPublicKey::from_b33(std::str::from_utf8(&bad).unwrap()).is_err());
    assert_eq!(
        BlindedPublicKey::new([0; 32], 7, false),
        Err(Error::Invalid)
    );
    assert_eq!(
        BlindedPublicKey::new(destination, 1, false),
        Err(Error::UnsupportedSignature)
    );
}

#[test]
fn utc_date_rollover_is_yyyymmdd() {
    assert_eq!(&date_string(0), b"19700101");
    assert_eq!(&date_string(946_684_800), b"20000101");
    // 2025-12-16 23:59:59 UTC and the next day.
    assert_eq!(&date_string(1_765_929_599), b"20251216");
    assert_eq!(&date_string(1_765_929_600), b"20251217");
    assert_eq!(&date_string(2_147_483_647), b"20380119");
}
