use ghosts_i2p_crypto::gost::{
    GostCurve, GostPrivateKey, GostPublicKey, gost_r3411_2012_256, gost_r3411_2012_512, verify_raw,
};

fn hex_bytes(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2));
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap())
        .collect()
}

#[test]
fn streebog_standard_vectors() {
    let example1 = [
        0x32, 0x31, 0x30, 0x39, 0x38, 0x37, 0x36, 0x35, 0x34, 0x33, 0x32, 0x31, 0x30, 0x39, 0x38,
        0x37, 0x36, 0x35, 0x34, 0x33, 0x32, 0x31, 0x30, 0x39, 0x38, 0x37, 0x36, 0x35, 0x34, 0x33,
        0x32, 0x31, 0x30, 0x39, 0x38, 0x37, 0x36, 0x35, 0x34, 0x33, 0x32, 0x31, 0x30, 0x39, 0x38,
        0x37, 0x36, 0x35, 0x34, 0x33, 0x32, 0x31, 0x30, 0x39, 0x38, 0x37, 0x36, 0x35, 0x34, 0x33,
        0x32, 0x31, 0x30,
    ];
    let example2 = [
        0xfb, 0xe2, 0xe5, 0xf0, 0xee, 0xe3, 0xc8, 0x20, 0xfb, 0xea, 0xfa, 0xeb, 0xef, 0x20, 0xff,
        0xfb, 0xf0, 0xe1, 0xe0, 0xf0, 0xf5, 0x20, 0xe0, 0xed, 0x20, 0xe8, 0xec, 0xe0, 0xeb, 0xe5,
        0xf0, 0xf2, 0xf1, 0x20, 0xff, 0xf0, 0xee, 0xec, 0x20, 0xf1, 0x20, 0xfa, 0xf2, 0xfe, 0xe5,
        0xe2, 0x20, 0x2c, 0xe8, 0xf6, 0xf3, 0xed, 0xe2, 0x20, 0xe8, 0xe6, 0xee, 0xe1, 0xe8, 0xf0,
        0xf2, 0xd1, 0x20, 0x2c, 0xe8, 0xf0, 0xf2, 0xe5, 0xe2, 0x20, 0xe5, 0xd1,
    ];
    let expected = [
        (
            &example1[..],
            "00557be5e584fd52a449b16b0251d05d27f94ab76cbaa6da890b59d8ef1e159d",
            "486f64c1917879417fef082b3381a4e211c324f074654c38823a7b76f830ad00fa1fbae42b1285c0352f227524bc9ab16254288dd6863dccd5b9f54a1ad0541b",
        ),
        (
            &example2[..],
            "508f7e553c06501d749a66fc28c6cac0b005746d97537fa85d9e40904efed29d",
            "28fbc9bada033b1460642bdcddb90c3fb3e56c497ccd0f62b8a2ad4935e85f037613966de4ee00531ae60f3b5a47f8dae06915d5f2f194996fcabf2622e6881e",
        ),
    ];
    for (message, hash256, hash512) in expected {
        assert_eq!(gost_r3411_2012_256(message), hex_bytes(hash256).as_slice());
        assert_eq!(gost_r3411_2012_512(message), hex_bytes(hash512).as_slice());
    }
}

#[test]
fn gost_signature_reference_vectors_and_roundtrip() {
    // Independent C++/OpenSSL reference vectors over fixed private scalars
    // 01..20 and 01..40 and message "ghosts-i2p legacy gost vector".
    let cases: [(GostCurve, usize, &str, &str); 2] = [
        (
            GostCurve::CryptoProA,
            32,
            "aa35ef69a2f782b0c399c4899854b621035d4cbec229f6f3d3d7fd99b4ee7b1bff9c1a2a6673e1b7092fa4f4eed0196c00eb16665c33090f1f6205ffc80c2688",
            "88e3839bd95dcccbaca9b1c8800463614e9325dc99c206abe6f619e2411c05930d61f89968f6a21ebb7a3c0510b178698ad9a262f011d3f43269f3c25fa3884e",
        ),
        (
            GostCurve::Tc26A512,
            64,
            "7e9ba6f3c7e06fb1634fa9164192512b2207371d114b51d0a548510b9e2e1249a0e98a4a528b0c4973a870b606adf1b76076208a35c25fff1ebd5e28d9b016221783f1c1453ce2b4370f65cdb4113b2a1b2abad6d38b7b1cbc34b01d597fcd746c8e466307a5f3fe7a27ba5bfbf514ab8794b1de6be21fc9479408e051483a3a",
            "462076487b6eb45ece3096602086cab8331a7e213dc06e712227d8cc8db969bddf187879bdf085adfc417ddf2313aba2781b3a78f50a4b12e019de33b106fbe355a134bcd79fb64fd69b091c41a35dc70b647e8ab192f256cd7c1fc3d8593940d6f9033b43af1b125df3cfd5acfbaf2cfeecebeceac02246f4987013d2f5b9e8",
        ),
    ];
    for (curve, width, public_hex, signature_hex) in cases {
        let scalar: Vec<u8> = (1..=width as u8).collect();
        let key = GostPrivateKey::from_bytes(curve, &scalar).unwrap();
        let public = key.public_key();
        assert_eq!(public.as_bytes(), hex_bytes(public_hex).as_slice());
        let parsed = GostPublicKey::from_bytes(curve, &hex_bytes(public_hex)).unwrap();
        assert_eq!(parsed.as_bytes(), public.as_bytes());
        let message = b"ghosts-i2p legacy gost vector";
        let signature = hex_bytes(signature_hex);
        assert!(parsed.verify_raw(message, &signature));
        assert!(verify_raw(curve, public.as_bytes(), message, &signature));
        assert!(!parsed.verify_raw(b"other message", &signature));
        let mut bad = signature.clone();
        bad[0] ^= 1;
        assert!(!parsed.verify_raw(message, &bad));
        assert!(!parsed.verify_raw(message, &signature[..signature.len() - 1]));

        let local = key.sign_raw(message).unwrap();
        assert_eq!(local.len(), curve.signature_len());
        assert!(parsed.verify_raw(message, &local));
        assert_eq!(local, key.sign_raw(message).unwrap());
        let generated = GostPrivateKey::generate(curve).unwrap();
        let signed = generated.sign_raw(b"generated gost").unwrap();
        assert!(
            generated
                .public_key()
                .verify_raw(b"generated gost", &signed)
        );
        assert!(!generated.public_key().verify_raw(b"wrong", &signed));

        let mut off_curve = hex_bytes(public_hex);
        off_curve[0] ^= 1;
        assert!(GostPublicKey::from_bytes(curve, &off_curve).is_err());
        assert!(GostPrivateKey::from_bytes(curve, &[0u8; 64][..width]).is_err());
        assert!(GostPublicKey::from_bytes(curve, &vec![0u8; width]).is_err());
    }
}
