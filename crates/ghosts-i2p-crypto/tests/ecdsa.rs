use ghosts_i2p_crypto::ecdsa::{
    Curve, P256PrivateKey, P256PublicKey, der_ecdsa_signature, verify_der, verify_p256_raw,
};
use num_bigint::BigUint;
fn hex<const N: usize>(input: &str) -> [u8; N] {
    let compact: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    assert_eq!(compact.len(), N * 2);
    std::array::from_fn(|i| u8::from_str_radix(&compact[2 * i..2 * i + 2], 16).expect("hex"))
}

// RFC 6979 Appendix A.2.5, NIST P-256 with SHA-256 and message "sample".
const SCALAR: &str = "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721";
const PUBLIC_X: &str = "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6";
const PUBLIC_Y: &str = "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299";
const SIGNATURE_R: &str = "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716";
const SIGNATURE_S: &str = "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8";

#[test]
fn rfc6979_p256_sha256_sign_and_verify_vector() {
    let scalar = hex::<32>(SCALAR);
    let key = P256PrivateKey::from_scalar_bytes(&scalar).unwrap();
    let public = key.public_key_sec1();
    assert_eq!(public[0], 0x04);
    assert_eq!(&public[1..33], &hex::<32>(PUBLIC_X));
    assert_eq!(&public[33..65], &hex::<32>(PUBLIC_Y));

    let signature = key.sign_sha256_raw(b"sample").unwrap();
    assert_eq!(&signature[..32], &hex::<32>(SIGNATURE_R));
    assert_eq!(&signature[32..], &hex::<32>(SIGNATURE_S));
    assert!(verify_p256_raw(&public, b"sample", &signature));
    assert!(
        P256PublicKey::from_sec1(&public)
            .unwrap()
            .verify_sha256_raw(b"sample", &signature)
    );
    assert!(!verify_p256_raw(&public, b"sample!", &signature));
    assert!(!verify_p256_raw(&public, b"sample", &signature[..63]));

    let mut tampered = signature;
    tampered[0] ^= 1;
    assert!(!verify_p256_raw(&public, b"sample", &tampered));

    let der = der_ecdsa_signature(
        &BigUint::from_bytes_be(&signature[..32]),
        &BigUint::from_bytes_be(&signature[32..]),
    );
    assert_eq!(verify_der(Curve::P256, &public, b"sample", &der), Ok(()));
    assert!(verify_der(Curve::P256, &public, b"other", &der).is_err());
    let attached = key.sign_sha256_der(b"sample").unwrap();
    assert_eq!(
        verify_der(Curve::P256, &public, b"sample", &attached),
        Ok(())
    );
}

#[test]
fn private_key_encodings_bounds_and_public_key_validation() {
    let scalar = hex::<32>(SCALAR);
    let key = P256PrivateKey::from_scalar_bytes(&scalar).unwrap();
    let sec1 = key.to_sec1_der();
    let reloaded = P256PrivateKey::from_sec1_der(&sec1).unwrap();
    assert_eq!(reloaded.public_key_sec1(), key.public_key_sec1());

    // Zero, order and oversized scalars are rejected.
    assert!(P256PrivateKey::from_scalar_bytes(&[0u8; 32]).is_err());
    assert!(P256PrivateKey::from_scalar_bytes(&[0xff; 32]).is_err());
    assert!(P256PrivateKey::from_scalar_bytes(&[0u8; 33]).is_err());
    assert!(P256PrivateKey::from_scalar_bytes(&[]).is_err());
    assert!(P256PrivateKey::from_sec1_der(&sec1[..sec1.len() - 1]).is_err());
    assert!(P256PrivateKey::from_sec1_der(&[0x30, 0x00]).is_err());

    // Build a minimal PKCS#8 wrapper around the SEC1 structure.
    let oid = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    let curve = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    let tlv = |tag: u8, content: &[u8]| {
        let mut out = vec![tag];
        if content.len() < 0x80 {
            out.push(content.len() as u8);
        } else {
            let bytes = (content.len() as u16).to_be_bytes();
            out.push(0x82);
            out.extend_from_slice(&bytes);
        }
        out.extend_from_slice(content);
        out
    };
    let algorithm = tlv(0x30, &[tlv(0x06, &oid), tlv(0x06, &curve)].concat());
    let mut body = tlv(0x02, &[0]);
    body.extend_from_slice(&algorithm);
    body.extend_from_slice(&tlv(0x04, &sec1));
    let pkcs8 = tlv(0x30, &body);
    let from_pkcs8 = P256PrivateKey::from_pkcs8_der(&pkcs8).unwrap();
    assert_eq!(from_pkcs8.public_key_sec1(), key.public_key_sec1());
    assert!(P256PrivateKey::from_pkcs8_der(&pkcs8[..pkcs8.len() - 1]).is_err());

    // Invalid public keys (wrong prefix, off-curve, zero) fail closed.
    let public = key.public_key_sec1();
    assert!(P256PublicKey::from_sec1(&[0x02; 65]).is_err());
    assert!(P256PublicKey::from_sec1(&[0; 65]).is_err());
    let mut off_curve = public;
    off_curve[64] ^= 1;
    assert!(P256PublicKey::from_sec1(&off_curve).is_err());
    assert!(P256PublicKey::from_sec1(&[0x04; 32]).is_err());
    assert!(verify_der(Curve::P256, &public, b"sample", &[0x30, 0x00]).is_err());

    // Scalar multiplication and signature paths do not panic on malformed DER.
    for bad in [
        &[][..],
        &[0x30][..],
        &[0x30, 0x80][..],
        &[0x30, 0x82, 0xff, 0xff][..],
        &[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01][..],
    ] {
        assert!(verify_der(Curve::P256, &public, b"sample", bad).is_err());
    }
}
