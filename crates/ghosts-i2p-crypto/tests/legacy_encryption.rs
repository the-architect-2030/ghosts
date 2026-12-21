use ghosts_i2p_crypto::legacy_encryption::*;
use zeroize::Zeroizing;

fn decode<const N: usize>(hex: &str) -> [u8; N] {
    assert_eq!(hex.len(), 2 * N);
    std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

#[test]
fn independent_elgamal_vector_and_roundtrip() {
    let priv_key = Zeroizing::new(decode::<256>(
        "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f200000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001",
    ));
    let pub_key = decode::<256>(
        "74c99b1a7acc3e2f4009fc224c73cfcbdf0d17399a1ef1dfc45b3d4cb7968c32578bf6d04c4f8348f3c6d9fc09e97c1a4b7d2d9cf383edb86f7fea54cb6fc613c6c21fa30792a448e290ae54b8d18596f3a1e4890e9603cf896e6605e50475d6f252c0cd628b31b7b97072c444455809c8abeeb5956c17b750c35c86ff8bd6dff6dd2f4b55e74c0fe00bb677904f7d7f9d4f73b269a1d06c5749f6bd8022294a53514bea395dd7098f0b20e25b081eb9ffd4b320d9d1e924d533d8d6d67d46016d711f90625a7a6c301fe39263a6e502a1a8f59b3cbd5d97ac457344586ac63edd31440dc295f60c3af8e11d54d28831a4ea03195e2a72660e40161b3ad795a2",
    );
    let data = Zeroizing::new(decode::<222>(
        "030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7dee5ecf3fa01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3dae1e8eff6fd040b121920272e353c434a51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2f900070e",
    ));
    let expected = Zeroizing::new(decode::<514>(
        "00ecd97c9569e5c80e7db483e230ea671ed6ca245f8db22a6e31200341fbdfcecdccf0493e0d0a8f51e0e55588664db9707becd39484a86e2be5baac52e32de41c6ed4a5ffe025db4d27c1a8be7d56b89829297ba2a4db6c680aa13ddf460d6bdd9b4ba3d35fb08450d089cbe33d7e9eea4fbff5870a16fc0b51ef11e03fe76de0e23a312d86bf7b6b3576b33fce38467fc12d652ee13b00aa6dfb8f4e4634b806e1504189abc76a9eb4999f3e213f45dab9885bb2a9bb9da4f0889d3aec1a8dbbf83aeae359320eb7d1f7c089a5af747261fdd48426cf5f115f2e852af818b00efd8337af8d703aa09cb05a82afefaf224159dde0529a8ec95126d39eb1300fc900e053b1c2a305191a16ae7266e5caef7d368d4e55fdefde7436d31956aa216911b94abbdfe2a36a1b3eb313c6a3d39b65d644fd22daa1ebf7f7ce4b571534e440ba24f946bf9e24b3bb1a155a46ed2bd335234222111da930e0bab93f1d3f44b34ba7402feb4c2ed909af7ee2969f817b6fe32ba804bbeaba83b0719bec9a107d4b3fbe7708beaaaa7875310ec083d2938dedca76e98787b7127dbde08f3902053a1c10835a21da2c07fde032917e7befb3fbd1ed17e5d43082a98f87d8f635e50b0fef9363ad545647a6126b64cee6b73d733013c31432302b8f682cf1ea58753c37e6440fc961d89f5c9ff9d14fa6eebb2a390b686131c34f1def31f87faad5",
    ));
    let k = Zeroizing::new(decode::<256>(
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000005ce0e9a56015fec5aadfa328ae398115",
    ));
    let enc = encrypt_with_k(&pub_key, &data, &k).unwrap();
    assert_eq!(*enc, *expected);
    assert_eq!(*decrypt(&priv_key, &enc).unwrap(), *data);
    let mut bad = *enc;
    bad[300] ^= 1;
    assert!(decrypt(&priv_key, &bad).is_err());
    let (private, public) = generate_keypair().unwrap();
    let randomized = encrypt(&public, &data).unwrap();
    assert_eq!(*decrypt(&private, &randomized).unwrap(), *data);
    assert!(Ciphertext::parse(&*expected).is_ok());
}

#[test]
fn elgamal_precomputation_matches_direct_exponentiation() {
    use ghosts_i2p_crypto::legacy_encryption::{
        Precomputation, encrypt_precomputed, encrypt_with_k_precomputed,
        generate_keypair_precomputed,
    };
    let data = Zeroizing::new([9u8; 222]);
    let (private, public) = generate_keypair().unwrap();
    let mut k = [0u8; 256];
    k[255] = 21;
    let precomputation = Precomputation::new();
    assert_eq!(
        encrypt_with_k_precomputed(&public, &data, &k, &precomputation).unwrap(),
        encrypt_with_k(&public, &data, &k).unwrap()
    );
    let randomized = encrypt_precomputed(&public, &data, &precomputation).unwrap();
    assert_eq!(*decrypt(&private, &randomized).unwrap(), *data);
    let (generated_private, generated_public) =
        generate_keypair_precomputed(&precomputation).unwrap();
    let encrypted = encrypt_precomputed(&generated_public, &data, &precomputation).unwrap();
    assert_eq!(*decrypt(&generated_private, &encrypted).unwrap(), *data);
}
