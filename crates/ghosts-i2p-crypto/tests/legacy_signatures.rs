use ghosts_i2p_crypto::legacy_signatures::{RsaCertificate, RsaPublicKey};
fn hex<const N: usize>(s: &str) -> [u8; N] {
    assert_eq!(s.len(), 2 * N);
    std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
}
#[test]
fn su3_raw_rsa_vector_and_cert_extraction() {
    let modulus = hex::<128>(
        "a49504da78492853f5eeb7cb622fe0711a118fa63c4b24fc8e1ac81c194f5f02d1fef904db80920b19abf77132cd24a41e284821f5ccb1aa30c0a5fec8c0c7f6e2331ab561e89c7d1d21bdfe77191cefb0c0d29d3b92a84a7aad860f0726316d326eaeabaf7ce9dae97463112930d11b549fbc75da5e50e45b0db84b275502b5",
    );
    let exponent = [1, 0, 1];
    let signature = hex::<128>(
        "a2d64fc8d305f93ac7d5f5d40bb9e75ae60b0e48bce9764a40a749d9086c0107dfa50454a597d870d84927bd07a5dbe48b1577ffad38c5befbcb48aac763cfd2f9ff732f8f349057fc3bf9e24e131adb2a8b16f0e02ce7c0a72088a37dd5cca68993fb19cb02cab9577431d6d5f11e0774c5b80eb73337570054ef5e5b12b2bc",
    );
    let digest = hex::<64>(
        "1df1e4fb26fd62000a8e0e3fe8897996b71646091b6c08ccaaa8ab624b11d6e54fb764d9ad45ca00dd5e7d4eddcf2908dc843bfedb4a654897ab3b4011a8e4e3",
    );
    let key = RsaPublicKey::new(&modulus, &exponent).unwrap();
    assert!(key.verify_raw_digest(&digest, &signature));
    assert!(key.verify_su3(b"hello ghosts-i2p", &signature));
    let mut bad = signature;
    bad[0] ^= 1;
    assert!(!key.verify_raw_digest(&digest, &bad));
    // Real DER certificate fixture generated externally; extract same modulus.
    let cert = hex::<499>(
        "308201ef30820158a003020102021415cc8498f526364148338a2b24a62acc45e5429b300d06092a864886f70d01010b0500301a3118301606035504030c0f67686f7374732d6932702d74657374301e170d3236313231363132343035365a170d3236313231373132343035365a301a3118301606035504030c0f67686f7374732d6932702d7465737430819f300d06092a864886f70d010101050003818d0030818902818100a49504da78492853f5eeb7cb622fe0711a118fa63c4b24fc8e1ac81c194f5f02d1fef904db80920b19abf77132cd24a41e284821f5ccb1aa30c0a5fec8c0c7f6e2331ab561e89c7d1d21bdfe77191cefb0c0d29d3b92a84a7aad860f0726316d326eaeabaf7ce9dae97463112930d11b549fbc75da5e50e45b0db84b275502b50203010001a3323030301d0603551d0e04160414fc1ffbf89063199e23662b71cd12c872b4d898aa300f0603551d130101ff040530030101ff300d06092a864886f70d01010b0500038181000f022971ec0cffa08bd022e3ff168f781d9e1f636766637cb8c406358d3fb2a5da1117a908cb4b3589abe07b06dc4fe37905adc56beb50841162f254f68784db14ac4663cabf216154031db5ef84098ccc1b4a9029144d40536d118f37a620baec09de747288190dd47102995ae39432db6763132c359a1dd527cd795a741a02",
    );
    let from_cert = RsaPublicKey::from_x509_der(&cert).unwrap();
    assert!(from_cert.verify_raw_digest(&digest, &signature));
    assert!(RsaPublicKey::from_x509_der(&cert[..cert.len() - 1]).is_err());
    let parsed_cert = RsaCertificate::from_x509_der(&cert).unwrap();
    assert_eq!(parsed_cert.common_name(), "ghosts-i2p-test");
    assert!(
        parsed_cert
            .public_key()
            .verify_raw_digest(&digest, &signature)
    );
}
