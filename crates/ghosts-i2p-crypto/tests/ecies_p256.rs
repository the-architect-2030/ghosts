use ghosts_i2p_crypto::ecies_p256::*;
use zeroize::Zeroizing;

fn decode<const N: usize>(hex: &str) -> [u8; N] {
    assert_eq!(hex.len(), 2 * N);
    std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

#[test]
fn independent_ecies_p256_vector_roundtrip_and_rejections() {
    let private = decode::<32>("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
    let ephemeral =
        decode::<32>("2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40");
    let public = decode::<64>(
        "515c3d6eb9e396b904d3feca7f54fdcd0cc1e997bf375dca515ad0a6c3b4035f4536be3a50f318fbf9a5475902a221502bef0d57e08c53b2cc0a56f17d9f9354",
    );
    let data = Zeroizing::new(decode::<222>(
        "030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7dee5ecf3fa01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3dae1e8eff6fd040b121920272e353c434a51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2f900070e",
    ));
    let expected = Zeroizing::new(decode::<514>(
        "001f140146bfb1b251f84f4ddbe0d4cdcfd77afd984a9520e35794021f8312bb9eec995a08b1fa7704df3dcc0b50a9665263fb7711f95f9f8a449c5096e47c892b00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000af725d992d2e690ff0d23af53ffe14368995b4150dac9dd61c3d42cbaeabb17489b3dc7aa3afa10c7a128b19837fb5eadacc1560cd7bab175d4fb23d83e33ee73101c8e2218a9a31c3ef35762b3e2864ed925f2ff89b9e68b4a737c16699ea1884e2e2a62a6b02ced04b79a89604ffa3078e005490054863380dc96b501311d35fcc670a0a749aa4ff87d3134b8d9845ceecbdb6d3bc36ca7c8e0593ab112bcd79fbc8b5b93c2654a9a1b01cdfe89f76b7df2b8480f0498b29d6d6480dd6d3c9f790ab67241b17393c12811566d77cd783c2ae8aa0e82b876c35cd0b1475bc643f98ebe6e0228d0e09699027080f7f06702e99137d612dd5bcbaf3ff26861f9e",
    ));
    let encrypted = encrypt_with_k(&public, &data, &ephemeral).unwrap();
    assert_eq!(*encrypted, *expected);
    assert_eq!(*decrypt(&private, &expected).unwrap(), *data);
    let mut bad = *expected;
    bad[300] ^= 1;
    assert_eq!(decrypt(&private, &bad).err(), Some(Error::InvalidBlock));
    let mut bad_point = *expected;
    bad_point[64] ^= 1;
    assert_eq!(decrypt(&private, &bad_point).err(), Some(Error::Element));
    let mut bad_padding = *expected;
    bad_padding[257] = 1;
    assert_eq!(decrypt(&private, &bad_padding).err(), Some(Error::Padding));
    let wrong_private =
        decode::<32>("1111111111111111111111111111111111111111111111111111111111111111");
    assert!(decrypt(&wrong_private, &expected).is_err());

    // Legacy key-file formats carry the same prefix plus 224/192 padding bytes.
    let (private_file, public_file) = generate_legacy_keypair().unwrap();
    let randomized = encrypt(&public_file, &data).unwrap();
    assert!(encrypt(&public[..], &data).is_ok());
    assert!(!randomized[..].iter().all(|byte| *byte == 0));
    assert!(decrypt(&private_file[..], &randomized).is_ok());
    let (private, public) = generate_keypair().unwrap();
    let randomized = encrypt(&public, &data).unwrap();
    assert_eq!(*decrypt(&private[..], &randomized).unwrap(), *data);
    assert_eq!(encrypt(&public[..63], &data).err(), Some(Error::Length));
}
