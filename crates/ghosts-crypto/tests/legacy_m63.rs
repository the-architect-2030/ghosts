//! Independent OpenSSL/Python-derived vectors for legacy DSA/ECDSA/RSA signing.
use ghosts_crypto::{
    dsa::{DsaPrivateKey, DsaPublicKey, verify_sha1},
    ecdsa::{Curve, EcdsaPrivateKey, EcdsaPublicKey, verify_raw},
    legacy_signatures::{RsaHash, RsaPrivateKey, RsaPublicKey},
};

fn hex_bytes(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2));
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap())
        .collect()
}
fn fixed<const N: usize>(text: &str) -> [u8; N] {
    let bytes = hex_bytes(text);
    assert_eq!(bytes.len(), N);
    bytes.try_into().unwrap()
}
const DSA_X: &str = "0102030405060708090a0b0c0d0e0f1011121314";
const DSA_Y: &str = "1ae2f76ecdd437bd0f874b59ab45df66c350043ff95d8738b5276c27c34e80a47c91e57a7273707ee30616bce3fd99f2df8c5abc5e03f764af00a81cb57ccc2bc8c74a0eff06c68032c7facb0ff58f5f38f43e6e374ca5be6886769e56a5ac76718de49073c32841421f0595cc0e4d11c43d2d0ff07528cd8708f77cfe9a628f";
const DSA_R: &str = "29d7018067075d79ad2753fd5f9bf7d06c419e27";
const DSA_S: &str = "03c355b7417491fd68294af6da173c7e698f6b78";
const P384_D: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f";
const P384_PUB: &str = "e62a3a94e407b16bff82947b56a30380269da64a130371cb641501d9b90b226a93d2e8c059b26530f025bd8d83d55613cc96e994d700581e2d9785cb2974e5e0a0937e71f09c7b51178b40cadb28e1444e387b9c2b967add040b087157c39836";
const P384_R: &str = "994c6cfb2b352be8b77354a959478181f8f400c6efd43bbc29707dab404082d90c5040c9ddeeaf521c7adb0e75073caa";
const P384_S: &str = "b5056adf55241990f9f066e135c1b9f76d714a1d049a93d0a3ed132afd6c2978efee3df9aa6ee752c73541c8997aab50";
const P384_DER_RFC6979_R: &str = "1b3d6396ec4de7167e8639e569663ba6fcb6a6b517864263bbba16029cc889209814349cd1f6882f89464c4e06f80405";
const P384_DER_RFC6979_S: &str = "241d2655e4eeb987dd9a332e3df0b427ea9a19c16d7603c86831c686a77fb13247ca8d69355f334b0facd3eb759bcd9b";
const P521_D: &str = "000101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101";
const P521_PUB: &str = "011309320fa79871907feccf8da286b6f3f6032f3e35e09d20cf0a6d26c4a9b511b996df76ce3ee6feb0f99e8607ae1d4216a1ce30ded77b7e0822c0e11d687e92e200d835271cdfc6cd9091adb1370c19cce0236b59ef5646857dbed1dbd362c0a135be1d2ff27b214ea8be204f521caf3d0f2e97fa46e28d0dcef716c02305629ec8b7";
const P521_R: &str = "01aa592bb5fc0bf054c5553e9998ebd6ed84ce8c9b1580be458833fdcc7bd0e9847206c4403c56cdc1ce2c8746d731152ac903a7f6eae436f2d7c8f6ccf851339411";
const P521_S: &str = "002978380e5d3e7a458193ab74735be6cfd22c69d6af1df7f725c5615388c1e1fa721cd9db966fd94685abcdb83c00d840d399547c1300e04f7046a877ec2ba93128";
const P521_DER_RFC6979_R: &str = "000a08243decd2623a26ad195ce2511da55c9857291d8917425da75a6a7089f9419b073b3bf4eaa0aa368967bb859a69f391a1c56f4b984a2e4983d94dcc272692c5";
const P521_DER_RFC6979_S: &str = "001e510cb2abb7c8dfa2803e4d7d1421f9c929b3b0831d80d23ba557b5ca8972cc3f449801d93da9ea5b0b16d1a75c188952da3bbef3e7838ae7900ae2d2f7415bfa";
const RSA_N: &str = "dc550da197596352ed664e29ee4f639d3d6697c6cfa27623661b1782254a12097109401ec37dc6838edf80089b305f6a492e1fadda76c8d61b78700595a1ea2f8b29bf01604120239d6853f901cf85b1889d6bd1f6fa0fab8d3999ed81beacc43d3663e6f3c3cd9238c27371b6123794acf5256dc7029f539b624362e25e8f571a1ba6a7fa1d99d8c286258132736e8953ee7e858fa08bb4025d8d345181d7c7181bce0b18f5caffe47ef52e24130752bb7569ee9bdf4a5b2ab9a079d24260f2b11be2cf39449d15339006efd38ec30495f1d2653e79ca4f022621a0e185f66913a6d8aaa2555c9c427d88c1bddec52d92901e672edfa8d72fb48132aba50619";
const RSA_E: &str = "010001";
const RSA_D: &str = "1d6830b08f8dbba6f6ce7fc232ef5fa13defb274338440764b0b74a0c72f52a6f5f2411f9a01f07be096cdf4d819a5b27edfec147d22fb7d301f6bfc22d3807925fec5627ea15293ce4f7d5dafb32de9db0cffb5ff5bb2b9b7d8a745beda5f1eb5f8cb6ea8bc4a74a8a4b359caee3582df6ebcb72127a572383bee3885740f77562fb9bdfdced35b120528ced427817440650ffc163e2a5bead7295cdef7be7b4ec760a9b745201fab7838f99cbd84d19a886f65606b77744d6ebb2fd2d4f5909cfbcb5f086f8db0092dc12edbb5dd22715ad281da8f2f72714d3134f99aa680bd5f41870f05a41b47519728f69c91e20d2a7e9fd0d19df6bf5896ee38c96a0d";
const RSA_SHA256_SIG: &str = "12ab9120bb86b03a65780abe144872c1da33cf78675fdfb0cc73eac5ab86173005aa850bd7d3ad4bff2b22931b4a806c8f0a0f424532dbe848dc4ccec95ebb8d8becb65f33d2ccc64b8829a31345193c4bcee60d1b820458bd1686696eca8b93cc705bc668a3407b586fa98f8ebad98cdeef3a405f636477691bf298ffd6a99adb20e35c5fa1fb0ad7824987c036134225ad5865aa18a7cd526d76ff7d6bc0a317d3975331ac42c039289fe3db4720b47e2a23ad6a440793048e2351bb8f6386bad7068440400bf0640ce10b5f166bcb0c8cc75c5c286ca9b37f8eb8c15c6d509521aa48c1b266f6d159cb52a0c249a3ba38090d1409fa7b07988f35c9c2432c";
const RSA_SHA384_SIG: &str = "2be6b792ebec7db2c413199e785b119a5f2a9a00a09e0273231b86271068a2c04a0ce5af41b73724d31ce296baf6669e106a1b5411b5a36a0095af683b262498920759aed73dd4d2856c4c09fef8e3f1fdec84e5e468854867a04e436b8e355459546018c03840c7c9d5c41aeaf2fcc965765214834ca60652482e9ee90bdb843d36a9368def81305a2d7080052cc04dce33f8dddf662ea86c3661754f4da237311be10b2ed2c9949d244c5ef31e046cea523000ad5fca8e2e28bc0db3ab74c8fb5228c424137567ac9407885a0e816f58e18751a6a82a906ecd19acf6268fa56ccf2693be880a6ce453552b34e45cb843452f29a107c3523dad77f94c83a626";
const RSA_SHA512_SIG: &str = "97de557abc17113284d4dbfba4a8416346ab472daf117c2bbe6e02397c849591ed6597a5551153a0b857f2bfc0651565d1552f740e9c2438e7731a9051bbd59ec8d9fb65f02a5e1e9da961e8552812c4c2eb39323b01bb60ae8e6d72a6a933e7ce5bcbfd3c5ae2827e4ec7b31a1454f3c2972c711eb4a6cb08b7c81d9590f0c8a2fabda0b1b9c2bc9bbb7108e246757176fec5afbe045a6fbeac79bd4dc295c32070badb0d29aeff2ba98a130b649f8d42c030f22e992e4b84d48e8bc9778d394ca5afa979e41e17698612d4e8b1a2ba919d6a077278f343ae8a89cef92a37737a8f508456a8fda25907f0e5e814fa0419b7d6cd397de63b334020660db64ee0";
const RSA_PKCS1_DER: &str = "308204a20201000282010100dc550da197596352ed664e29ee4f639d3d6697c6cfa27623661b1782254a12097109401ec37dc6838edf80089b305f6a492e1fadda76c8d61b78700595a1ea2f8b29bf01604120239d6853f901cf85b1889d6bd1f6fa0fab8d3999ed81beacc43d3663e6f3c3cd9238c27371b6123794acf5256dc7029f539b624362e25e8f571a1ba6a7fa1d99d8c286258132736e8953ee7e858fa08bb4025d8d345181d7c7181bce0b18f5caffe47ef52e24130752bb7569ee9bdf4a5b2ab9a079d24260f2b11be2cf39449d15339006efd38ec30495f1d2653e79ca4f022621a0e185f66913a6d8aaa2555c9c427d88c1bddec52d92901e672edfa8d72fb48132aba506190203010001028201001d6830b08f8dbba6f6ce7fc232ef5fa13defb274338440764b0b74a0c72f52a6f5f2411f9a01f07be096cdf4d819a5b27edfec147d22fb7d301f6bfc22d3807925fec5627ea15293ce4f7d5dafb32de9db0cffb5ff5bb2b9b7d8a745beda5f1eb5f8cb6ea8bc4a74a8a4b359caee3582df6ebcb72127a572383bee3885740f77562fb9bdfdced35b120528ced427817440650ffc163e2a5bead7295cdef7be7b4ec760a9b745201fab7838f99cbd84d19a886f65606b77744d6ebb2fd2d4f5909cfbcb5f086f8db0092dc12edbb5dd22715ad281da8f2f72714d3134f99aa680bd5f41870f05a41b47519728f69c91e20d2a7e9fd0d19df6bf5896ee38c96a0d02818100f6f5333481ffc4b934ff798a75b76add26cf92ca1c3c869c992b69040da298c5ff8039907d5e2a1b3a99229c2d78b778377ff4921247c8ca24b0177301f555456b379b578e4462a4a8d9527a0aa915da3fd03c20d29dba781fd5c7250843dbdcd73e426ec55bf407df49864c24fa6ec5570b5a17ae20d236dcc9245d0bb7b1fb02818100e46648e7a4d01816eff1e1e750861d9c42638a8f92950658f6abcc8fc894a9022bdfef68c93976e69b71627b519eaf863eb627d69644e378d2ac202565b75c9576769acbd116ef9d8f05a83cdcfb8b25df9ee2411cb8539314501abc27789897118841c2726458d61472f304f45d93b4266e26423b5e9d407e7d046c815a7ffb028180727891f5a2d495b16bb987f30041b6cd2ff2438e5fac46914c066d352dc4d29fe4a0e10df2aeb541cdd5b1cf46dc8fdeaf8b26289744a2f3e031a78cedb9747f2b05a981da3624ab428109d3fc21083a141e47e0c6ffc9b168c045010b65b90212db8f1b9d6bd41fda0650b3f6e806747eb68a5a33a28f0e5325013008006c0502818051b415586828d8b53bd8774b5c0ede00cbeef7de2c3d8b2bbff1ed1772555bb01f29d866cfb4f2c7c3cb67c35d8b3a96f7500a284551175e5d5e9d914335b8b4eecfb6c83a5fce0fbaddf734ee883d5aab08173fdb9a44ab5494e33b73933c62ae2ee3f73f1c8e7ae68dc849797110295da601a1a7c34cd5896a076f1946da890281800439faf5310dae835c084d9f39c64ae09ced568c3742398cd522981e1809e100ea86117a0746f02c7c8874d3102dddeb9f1d8bd2e522af8f24b125992fad3ec5c14a7fe5aad494e84919d28e77fb63666dfabd6b6e988699559658ee091fa5bd62fccac6b9a43090d604cc3f8dd7019f4c7aec69240c632c15c04f4413c09d72";
const RSA_PKCS8_DER: &str = "308204bc020100300d06092a864886f70d0101010500048204a6308204a20201000282010100dc550da197596352ed664e29ee4f639d3d6697c6cfa27623661b1782254a12097109401ec37dc6838edf80089b305f6a492e1fadda76c8d61b78700595a1ea2f8b29bf01604120239d6853f901cf85b1889d6bd1f6fa0fab8d3999ed81beacc43d3663e6f3c3cd9238c27371b6123794acf5256dc7029f539b624362e25e8f571a1ba6a7fa1d99d8c286258132736e8953ee7e858fa08bb4025d8d345181d7c7181bce0b18f5caffe47ef52e24130752bb7569ee9bdf4a5b2ab9a079d24260f2b11be2cf39449d15339006efd38ec30495f1d2653e79ca4f022621a0e185f66913a6d8aaa2555c9c427d88c1bddec52d92901e672edfa8d72fb48132aba506190203010001028201001d6830b08f8dbba6f6ce7fc232ef5fa13defb274338440764b0b74a0c72f52a6f5f2411f9a01f07be096cdf4d819a5b27edfec147d22fb7d301f6bfc22d3807925fec5627ea15293ce4f7d5dafb32de9db0cffb5ff5bb2b9b7d8a745beda5f1eb5f8cb6ea8bc4a74a8a4b359caee3582df6ebcb72127a572383bee3885740f77562fb9bdfdced35b120528ced427817440650ffc163e2a5bead7295cdef7be7b4ec760a9b745201fab7838f99cbd84d19a886f65606b77744d6ebb2fd2d4f5909cfbcb5f086f8db0092dc12edbb5dd22715ad281da8f2f72714d3134f99aa680bd5f41870f05a41b47519728f69c91e20d2a7e9fd0d19df6bf5896ee38c96a0d02818100f6f5333481ffc4b934ff798a75b76add26cf92ca1c3c869c992b69040da298c5ff8039907d5e2a1b3a99229c2d78b778377ff4921247c8ca24b0177301f555456b379b578e4462a4a8d9527a0aa915da3fd03c20d29dba781fd5c7250843dbdcd73e426ec55bf407df49864c24fa6ec5570b5a17ae20d236dcc9245d0bb7b1fb02818100e46648e7a4d01816eff1e1e750861d9c42638a8f92950658f6abcc8fc894a9022bdfef68c93976e69b71627b519eaf863eb627d69644e378d2ac202565b75c9576769acbd116ef9d8f05a83cdcfb8b25df9ee2411cb8539314501abc27789897118841c2726458d61472f304f45d93b4266e26423b5e9d407e7d046c815a7ffb028180727891f5a2d495b16bb987f30041b6cd2ff2438e5fac46914c066d352dc4d29fe4a0e10df2aeb541cdd5b1cf46dc8fdeaf8b26289744a2f3e031a78cedb9747f2b05a981da3624ab428109d3fc21083a141e47e0c6ffc9b168c045010b65b90212db8f1b9d6bd41fda0650b3f6e806747eb68a5a33a28f0e5325013008006c0502818051b415586828d8b53bd8774b5c0ede00cbeef7de2c3d8b2bbff1ed1772555bb01f29d866cfb4f2c7c3cb67c35d8b3a96f7500a284551175e5d5e9d914335b8b4eecfb6c83a5fce0fbaddf734ee883d5aab08173fdb9a44ab5494e33b73933c62ae2ee3f73f1c8e7ae68dc849797110295da601a1a7c34cd5896a076f1946da890281800439faf5310dae835c084d9f39c64ae09ced568c3742398cd522981e1809e100ea86117a0746f02c7c8874d3102dddeb9f1d8bd2e522af8f24b125992fad3ec5c14a7fe5aad494e84919d28e77fb63666dfabd6b6e988699559658ee091fa5bd62fccac6b9a43090d604cc3f8dd7019f4c7aec69240c632c15c04f4413c09d72";

#[test]
fn dsa_sha1_open_ssl_vector_roundtrip_and_rejections() {
    let x = fixed::<20>(DSA_X);
    let public_expected = fixed::<128>(DSA_Y);
    let key = DsaPrivateKey::from_bytes(&x).unwrap();
    assert_eq!(key.public_key().to_bytes(), public_expected);
    assert_eq!(key.to_bytes()[..], x);
    let parsed = DsaPublicKey::from_bytes(&public_expected).unwrap();
    let signature = [fixed::<20>(DSA_R).as_slice(), &fixed::<20>(DSA_S)].concat();
    let message = b"ghosts legacy dsa vector";
    assert!(parsed.verify_sha1(message, &signature));
    assert!(verify_sha1(&public_expected, message, &signature));
    assert!(!parsed.verify_sha1(b"other message", &signature));
    let mut bad = signature.clone();
    bad[0] ^= 1;
    assert!(!parsed.verify_sha1(message, &bad));
    assert!(!parsed.verify_sha1(message, &signature[..39]));
    let local = key.sign_sha1(message);
    assert!(parsed.verify_sha1(message, &local));
    assert_eq!(local, key.sign_sha1(message));
    let generated = DsaPrivateKey::generate().unwrap();
    let signed = generated.sign_sha1(b"generated dsa");
    assert!(
        generated
            .public_key()
            .verify_sha1(b"generated dsa", &signed)
    );
    assert!(DsaPrivateKey::from_bytes(&[0; 20]).is_err());
    assert!(DsaPublicKey::from_bytes(&[0; 127]).is_err());
}

#[test]
fn p384_and_p521_open_ssl_vectors_and_rfc6979() {
    let p384_d = hex_bytes(P384_D);
    let p384 = EcdsaPrivateKey::from_scalar_bytes(Curve::P384, &p384_d).unwrap();
    let p384_pub = fixed::<96>(P384_PUB);
    assert_eq!(p384.public_key().as_bytes(), p384_pub);
    let p384_sig = [fixed::<48>(P384_R).as_slice(), &fixed::<48>(P384_S)].concat();
    let p384_msg = b"ghosts legacy p384 vector";
    assert!(p384.public_key().verify_raw(p384_msg, &p384_sig));
    assert!(verify_raw(Curve::P384, &p384_pub, p384_msg, &p384_sig));
    assert!(!verify_raw(Curve::P384, &p384_pub, b"wrong", &p384_sig));
    let mut bad = p384_sig.clone();
    bad[10] ^= 1;
    assert!(!p384.public_key().verify_raw(p384_msg, &bad));
    assert!(!p384.public_key().verify_raw(p384_msg, &p384_sig[..95]));
    let deterministic = [
        fixed::<48>(P384_DER_RFC6979_R).as_slice(),
        &fixed::<48>(P384_DER_RFC6979_S),
    ]
    .concat();
    assert_eq!(p384.sign_raw(b"sample").unwrap(), deterministic);
    assert!(p384.public_key().verify_raw(b"sample", &deterministic));

    let p521_d = hex_bytes(P521_D);
    let p521 = EcdsaPrivateKey::from_scalar_bytes(Curve::P521, &p521_d).unwrap();
    let p521_pub = fixed::<132>(P521_PUB);
    assert_eq!(p521.public_key().as_bytes(), p521_pub);
    let p521_sig = [fixed::<66>(P521_R).as_slice(), &fixed::<66>(P521_S)].concat();
    let p521_msg = b"ghosts legacy p521 vector";
    assert!(p521.public_key().verify_raw(p521_msg, &p521_sig));
    assert!(verify_raw(Curve::P521, &p521_pub, p521_msg, &p521_sig));
    let mut bad = p521_sig.clone();
    bad[130] ^= 1;
    assert!(!p521.public_key().verify_raw(p521_msg, &bad));
    assert!(!verify_raw(Curve::P384, &p384_pub, p521_msg, &p521_sig));
    let deterministic = [
        fixed::<66>(P521_DER_RFC6979_R).as_slice(),
        &fixed::<66>(P521_DER_RFC6979_S),
    ]
    .concat();
    assert_eq!(p521.sign_raw(b"sample").unwrap(), deterministic);
    assert!(p521.public_key().verify_raw(b"sample", &deterministic));

    for curve in [Curve::P256, Curve::P384, Curve::P521] {
        let generated = EcdsaPrivateKey::generate(curve).unwrap();
        let signature = generated.sign_raw(b"generated").unwrap();
        assert_eq!(signature.len(), curve.raw_signature_len());
        assert!(generated.public_key().verify_raw(b"generated", &signature));
        assert!(!generated.public_key().verify_raw(b"different", &signature));
        let raw = generated.public_key().as_bytes().to_vec();
        assert_eq!(
            EcdsaPublicKey::from_raw(curve, &raw).unwrap().as_bytes(),
            raw
        );
        let mut off_curve = raw;
        off_curve[0] ^= 1;
        assert!(EcdsaPublicKey::from_raw(curve, &off_curve).is_err());
    }
}

#[test]
fn rsa_pkcs1_v1_5_vectors_der_roundtrip_and_keygen() {
    let n = hex_bytes(RSA_N);
    let e = hex_bytes(RSA_E);
    let d = hex_bytes(RSA_D);
    let private = RsaPrivateKey::from_components(&n, &e, &d).unwrap();
    let public = private.public_key();
    assert_eq!(public.modulus_bytes(), n);
    for (hash, message, signature, label) in [
        (
            RsaHash::Sha256,
            b"ghosts legacy rsa sha256".as_slice(),
            RSA_SHA256_SIG,
            "sha256",
        ),
        (
            RsaHash::Sha384,
            b"ghosts legacy rsa sha384".as_slice(),
            RSA_SHA384_SIG,
            "sha384",
        ),
        (
            RsaHash::Sha512,
            b"ghosts legacy rsa sha512".as_slice(),
            RSA_SHA512_SIG,
            "sha512",
        ),
    ] {
        let sig = hex_bytes(signature);
        assert!(public.verify_pkcs1v15(hash, message, &sig), "{label}");
        assert!(!public.verify_pkcs1v15(hash, b"tampered", &sig), "{label}");
        let mut bad = sig.clone();
        bad[0] ^= 1;
        assert!(!public.verify_pkcs1v15(hash, message, &bad), "{label}");
        assert_eq!(
            private.sign_pkcs1v15(hash, message).unwrap(),
            sig,
            "{label}"
        );
        assert!(!public.verify_pkcs1v15(hash, message, &sig[..sig.len() - 1]));
    }
    // SPKI export/parse round trips.
    let spki = public.to_spki_der();
    let reparsed = RsaPublicKey::from_der_spki(&spki).unwrap();
    assert_eq!(reparsed.modulus_bytes(), n);
    assert_eq!(reparsed.exponent_bytes(), e);
    // OpenSSL PKCS#1 and PKCS#8 DER parse and re-export.
    let pkcs1 = hex_bytes(RSA_PKCS1_DER);
    let pkcs8 = hex_bytes(RSA_PKCS8_DER);
    let from_pkcs1 = RsaPrivateKey::from_pkcs1_der(&pkcs1).unwrap();
    let from_pkcs8 = RsaPrivateKey::from_pkcs8_der(&pkcs8).unwrap();
    assert_eq!(from_pkcs1.public_key().modulus_bytes(), n);
    assert_eq!(from_pkcs8.public_key().modulus_bytes(), n);
    assert_eq!(from_pkcs1.to_pkcs1_der().unwrap(), pkcs1);
    assert_eq!(from_pkcs8.to_pkcs8_der().unwrap(), pkcs8);
    assert!(RsaPrivateKey::from_pkcs1_der(&pkcs1[..pkcs1.len() - 1]).is_err());
    // Fast 512-bit generation exercises keygen, CRT export and roundtrip.
    let generated = RsaPrivateKey::generate(512).unwrap();
    let message = b"generated rsa";
    let signature = generated.sign_pkcs1v15(RsaHash::Sha256, message).unwrap();
    assert!(
        generated
            .public_key()
            .verify_pkcs1v15(RsaHash::Sha256, message, &signature)
    );
    assert!(
        !generated
            .public_key()
            .verify_pkcs1v15(RsaHash::Sha256, b"no", &signature)
    );
    let der = generated.to_pkcs1_der().unwrap();
    let loaded = RsaPrivateKey::from_pkcs1_der(&der).unwrap();
    assert_eq!(
        loaded.sign_pkcs1v15(RsaHash::Sha256, message).unwrap(),
        signature
    );
    assert!(RsaPrivateKey::generate(513).is_err());
}
