use ghosts_crypto::legacy_signatures::{RsaCertificate, RsaPublicKey};
fn hex<const N: usize>(s: &str) -> [u8; N] {
    assert_eq!(s.len(), 2 * N);
    std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
}
#[test]
fn su3_raw_rsa_vector_and_cert_extraction() {
    let modulus = hex::<128>(
        "b017748d8b5f1a2a762b0cbd83f7ebbdccabccdd20f217e094559709db9583a99f2d07b9726a10e68fb800fd65785a5d258e615cb60518559a07be771a8be26448818611f0cc80f0db2aabf85b06a8185a32739f7a289d23b2d4a0a2000ab4a9c6e14e6c25823a876f0c5ac6736e8bcb7bbe09f221ae032e2ef64cf345ca95bf",
    );
    let exponent = [1, 0, 1];
    let signature = hex::<128>(
        "9fcf361eb5f1b842ded70cd390487b1405a758a300110f6d4f0ef1d5d1f10c05b20d4911c737488ee689c323af40a361ac999ca1bdb96c9f02045028ff32fa5093c2e5add330e2f4dfb57ac42e26e821bd24c51e8c466807584b9c96c9686de852778aeeff1fab2de7e8289cb5c110f507f0e4c177fad02054cd049ed512376c",
    );
    let digest = hex::<64>(
        "fb268799f2afbd4d107308622142ac4abf3f574bfe8cd4ab982228f3a5b778d102d531e0db3ee5a70c15f368e34f6e22ad5f71cf7639f8cc39c77fc95f80b969",
    );
    let key = RsaPublicKey::new(&modulus, &exponent).unwrap();
    assert!(key.verify_raw_digest(&digest, &signature));
    assert!(key.verify_su3(b"hello ghosts", &signature));
    let mut bad = signature;
    bad[0] ^= 1;
    assert!(!key.verify_raw_digest(&digest, &bad));
    // Real DER certificate fixture generated externally; extract same modulus.
    let cert = hex::<491>(
        "308201e730820150a003020102021464c35238401864476acde0055487afa9773480e5300d06092a864886f70d01010b050030163114301206035504030c0b67686f7374732d74657374301e170d3236313231363132343035365a170d3236313231373132343035365a30163114301206035504030c0b67686f7374732d7465737430819f300d06092a864886f70d010101050003818d0030818902818100b017748d8b5f1a2a762b0cbd83f7ebbdccabccdd20f217e094559709db9583a99f2d07b9726a10e68fb800fd65785a5d258e615cb60518559a07be771a8be26448818611f0cc80f0db2aabf85b06a8185a32739f7a289d23b2d4a0a2000ab4a9c6e14e6c25823a876f0c5ac6736e8bcb7bbe09f221ae032e2ef64cf345ca95bf0203010001a3323030301d0603551d0e04160414f499b3f99eec49352f7e5a88ee4f71d70d349a67300f0603551d130101ff040530030101ff300d06092a864886f70d01010b0500038181001fd4957b2464f14aa117304b1ad0e1eb9be2bb8ae51e5a653351cf22987ae44bfcc2fe18ae66f3919a4819907d871ab93e2f646aba40a182d01efaa7ca125de01f30c1ccf91f0cba019a2ca9ba20d3099ea32ccc172cdc054d0c7658412bda3875c3e88a79e27e5d88e61cc1f9ee12d738832cd8834a368e484527668a2e7150",
    );
    let from_cert = RsaPublicKey::from_x509_der(&cert).unwrap();
    assert!(from_cert.verify_raw_digest(&digest, &signature));
    assert!(RsaPublicKey::from_x509_der(&cert[..cert.len() - 1]).is_err());
    let parsed_cert = RsaCertificate::from_x509_der(&cert).unwrap();
    assert_eq!(parsed_cert.common_name(), "ghosts-test");
    assert!(
        parsed_cert
            .public_key()
            .verify_raw_digest(&digest, &signature)
    );
}
