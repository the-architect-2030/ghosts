#![cfg(target_os = "linux")]
#[path = "../crates/ghosts-i2p-core/tests/support/storage_fixture.rs"]
mod support;
use ghosts_i2p_core::family as family_names;
use ghosts_i2p_netdb::family::{FamilyCertificates, FamilySigner};
use std::process::Command;
use support::Fixture;

fn openssl(args: &[&str]) {
    let status = Command::new("openssl")
        .args(args)
        .status()
        .expect("run openssl");
    assert!(status.success(), "openssl {args:?}");
}

#[test]
fn family_certificate_and_claim_interop_with_openssl() {
    if std::env::var_os("GHOSTS_I2P_RUN_REFERENCE_TESTS").is_none() {
        return;
    }
    let tmp = Fixture::new();
    let dir = tmp.path();

    // Ghosts-I2P-created key/certificate parse in OpenSSL; an OpenSSL signature
    // over our claim message verifies with our public key.
    let signer = FamilySigner::generate().unwrap();
    let cert_pem = signer
        .create_certificate_pem("opensslfam", 1_700_000_000, 1_800_000_000)
        .unwrap();
    let key_pem = signer.to_pem();
    let cert_path = dir.join("ghosts-i2p.crt");
    let key_path = dir.join("ghosts-i2p.key");
    std::fs::write(&cert_path, cert_pem).unwrap();
    std::fs::write(&key_path, key_pem).unwrap();
    openssl(&[
        "x509",
        "-in",
        cert_path.to_str().unwrap(),
        "-noout",
        "-subject",
        "-checkend",
        "0",
    ]);
    openssl(&[
        "pkey",
        "-in",
        key_path.to_str().unwrap(),
        "-check",
        "-noout",
    ]);
    let public_pem = Command::new("openssl")
        .args(["pkey", "-in", key_path.to_str().unwrap(), "-pubout"])
        .output()
        .unwrap();
    assert!(public_pem.status.success());
    let public_path = dir.join("ghosts-i2p.pub");
    std::fs::write(&public_path, public_pem.stdout).unwrap();
    let identity = ghosts_i2p_core::wire::RouterHash::from_bytes([0x42; 32]);
    let claim = signer.sign_claim("OpenSSLFam", &identity).unwrap();
    let mut raw = [0u8; 64];
    let written = ghosts_i2p_core::encoding::base64_decode(
        claim.as_bytes(),
        &mut raw,
        ghosts_i2p_core::encoding::Limits {
            input: 128,
            output: 64,
        },
    )
    .unwrap();
    assert_eq!(written, 64);
    let der = ghosts_i2p_crypto::ecdsa::der_ecdsa_signature(
        &num_bigint::BigUint::from_bytes_be(&raw[..32]),
        &num_bigint::BigUint::from_bytes_be(&raw[32..]),
    );
    let sig_path = dir.join("claim.sig");
    std::fs::write(&sig_path, der).unwrap();
    let mut message = family_names::normalize_name("OpenSSLFam")
        .unwrap()
        .into_bytes();
    message.extend_from_slice(identity.as_bytes());
    let message_path = dir.join("claim.bin");
    std::fs::write(&message_path, message).unwrap();
    let verify = Command::new("openssl")
        .args([
            "dgst",
            "-sha256",
            "-verify",
            public_path.to_str().unwrap(),
            "-signature",
            sig_path.to_str().unwrap(),
            message_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        verify.status.success(),
        "{}",
        String::from_utf8_lossy(&verify.stderr)
    );

    // OpenSSL-created SEC1 key and self-signed certificate parse in Ghosts-I2P.
    let ec_key = dir.join("openssl.key");
    let ec_cert = dir.join("openssl.crt");
    openssl(&[
        "ecparam",
        "-name",
        "prime256v1",
        "-genkey",
        "-noout",
        "-out",
        ec_key.to_str().unwrap(),
    ]);
    openssl(&[
        "req",
        "-x509",
        "-new",
        "-key",
        ec_key.to_str().unwrap(),
        "-out",
        ec_cert.to_str().unwrap(),
        "-days",
        "1",
        "-subj",
        "/CN=fromopenssl.family.i2p.net",
    ]);
    let key_text = std::fs::read_to_string(&ec_key).unwrap();
    let cert_text = std::fs::read_to_string(&ec_cert).unwrap();
    let loaded = FamilySigner::from_pem(&key_text).unwrap();
    let mut certs = FamilyCertificates::new();
    assert_eq!(
        certs.add_pem_certificate(&cert_text).unwrap(),
        "fromopenssl"
    );
    assert!(certs.public_key_matches("fromopenssl", &loaded.public_key()));
    assert_ne!(signer.public_key(), loaded.public_key());
}
