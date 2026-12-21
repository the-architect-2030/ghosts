//! Identity/certificate container tests (M16 slice 1/2).
//!
//! Expected hashes are independent SHA-256 values computed outside the crate over
//! the exact serialized bytes; the tests do not recompute them with the code
//! under test. All fixtures are synthetic.

use ghosts_i2p_core::wire::Hash32;
use ghosts_i2p_crypto::modern::ed25519::Ed25519Private;
use ghosts_i2p_protocol::identity::*;

fn standard_bytes() -> [u8; 387] {
    let mut bytes = [0u8; 387];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = (index % 256) as u8;
    }
    for (offset, byte) in bytes[256..384].iter_mut().enumerate() {
        *byte = (255 - offset) as u8;
    }
    bytes[384..387].fill(0); // certificate [type, len_hi, len_lo]
    bytes
}

fn hex_bytes(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|index| u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).unwrap())
        .collect()
}

fn hex(hash: &Hash32) -> String {
    hash.as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[test]
fn null_certificate_identity_hashes_exactly() {
    let bytes = standard_bytes();
    let identity = Identity::from_bytes(&bytes).unwrap();
    assert_eq!(identity.as_bytes(), &bytes);
    assert_eq!(identity.certificate_type(), CERTIFICATE_TYPE_NULL);
    assert_eq!(identity.certificate_length(), 0);
    assert_eq!(
        hex(&identity.hash()),
        "7d494831492e587b656a559792b428b5114efe5e3ad65895e5dd773cb69e1f2c"
    );
    // A short buffer is rejected rather than read past.
    assert!(Identity::from_bytes(&bytes[..386]).is_none());
}

#[test]
fn ed25519_extended_identity_round_trips_and_hashes_exactly() {
    // RFC 8032 section 7.1 TEST 1 public key, used only as a fixed fixture.
    let public = hex_bytes("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&[0x11u8; 256]);
    bytes.extend_from_slice(&[0x22u8; 96]);
    bytes.extend_from_slice(&public);
    bytes.extend_from_slice(&[CERTIFICATE_TYPE_KEY, 0, 4]);
    bytes.extend_from_slice(&[0, 7, 0, 4]);

    let (identity, consumed) = IdentityEx::from_bytes(&bytes).unwrap();
    assert_eq!(consumed, 391);
    assert_eq!(identity.full_len(), 391);
    assert_eq!(identity.to_bytes(), bytes);
    assert_eq!(
        hex(identity.ident_hash()),
        "c877112cbcd92ab164832da363514346659d8de38e340e0df923c81a34460000"
    );
    assert_eq!(
        identity.signing_key_type(),
        SigningKeyType::EdDsaSha512Ed25519
    );
    assert_eq!(identity.crypto_key_type(), CryptoKeyType::EciesX25519Aead);
    assert_eq!(identity.signing_public_key().unwrap(), public);
    assert_eq!(identity.signature_len().unwrap(), 64);
    // An extended identity hashes the full serialized bytes, not just the
    // 387-byte standard prefix.
    assert_ne!(
        identity.standard().hash().as_bytes(),
        identity.ident_hash().as_bytes()
    );
}

#[test]
fn p521_excess_key_bytes_are_appended() {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&[0x33u8; 256]);
    bytes.extend_from_slice(&[0x44u8; 128]);
    bytes.extend_from_slice(&[CERTIFICATE_TYPE_KEY, 0, 8]);
    bytes.extend_from_slice(&[0, 3, 0, 4, 0xaa, 0xbb, 0xcc, 0xdd]);

    let (identity, consumed) = IdentityEx::from_bytes(&bytes).unwrap();
    assert_eq!(consumed, 395);
    assert_eq!(
        hex(identity.ident_hash()),
        "4aee148f2ddb55f5af3a4af86f89d3102a4f546e51bdc21df4cf5ba04708a6d5"
    );
    assert_eq!(identity.signing_key_type(), SigningKeyType::EcdsaSha512P521);
    let key = identity.signing_public_key().unwrap();
    assert_eq!(key.len(), 132);
    assert_eq!(&key[..128], &[0x44u8; 128]);
    assert_eq!(&key[128..], &[0xaa, 0xbb, 0xcc, 0xdd]);
    assert_eq!(identity.signature_len().unwrap(), 132);
}

#[test]
fn default_types_follow_the_reference_and_legacy_verification_is_unsupported() {
    let identity_bytes = standard_bytes();
    let (identity, _) = IdentityEx::from_bytes(&identity_bytes).unwrap();
    assert_eq!(identity.signing_key_type(), SigningKeyType::DsaSha1);
    assert_eq!(identity.crypto_key_type(), CryptoKeyType::ElGamal);
    assert_eq!(identity.signing_public_key().unwrap().len(), 128);
    assert_eq!(identity.signature_len().unwrap(), 40);
    // Zero is not a valid DSA public value, so verification fails closed.
    assert_eq!(
        identity.verify(b"message", &[0u8; 40]),
        Err(IdentityError::InvalidSigningPublicKey)
    );
}

#[test]
fn ed25519_identity_verifies_signatures_and_rejects_tampering() {
    let private = Ed25519Private::from_seed(&[3u8; 32]);
    let public = private.public_key().as_bytes();
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&[0u8; 256]);
    bytes.extend_from_slice(&[0u8; 96]);
    bytes.extend_from_slice(&public);
    bytes.extend_from_slice(&[CERTIFICATE_TYPE_KEY, 0, 4]);
    bytes.extend_from_slice(&[0, 7, 0, 4]);
    let (identity, _) = IdentityEx::from_bytes(&bytes).unwrap();

    let message = b"the identity signs this";
    let signature = private.sign(message);
    assert!(identity.verify(message, &signature).unwrap());
    assert!(!identity.verify(b"other message", &signature).unwrap());

    let mut tampered = signature;
    tampered[0] ^= 0x01;
    assert!(!identity.verify(message, &tampered).unwrap());

    assert_eq!(
        identity.verify(message, &signature[..63]),
        Err(IdentityError::SignatureLength {
            expected: 64,
            actual: 63,
        })
    );
}

#[test]
fn malformed_certificates_are_rejected() {
    // Extended length runs past the buffer.
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&[0u8; 384]);
    bytes.extend_from_slice(&[CERTIFICATE_TYPE_KEY, 0, 8]);
    bytes.extend_from_slice(&[0, 7, 0]); // only 3 of the promised 8
    assert_eq!(
        IdentityEx::from_bytes(&bytes).unwrap_err(),
        IdentityError::ExtendedLengthExceeded
    );

    // Too short for even the standard identity.
    assert_eq!(
        IdentityEx::from_bytes(&[0u8; 100]).unwrap_err(),
        IdentityError::TruncatedIdentity
    );

    // A KEY certificate whose extended length is below 2 falls back to DSA-SHA1,
    // matching the reference (`GetSigningKeyType` defaults to DSA).
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&[0u8; 387]);
    bytes[384] = CERTIFICATE_TYPE_KEY;
    bytes[385] = 0;
    bytes[386] = 1;
    bytes.push(0);
    let (identity, _) = IdentityEx::from_bytes(&bytes).unwrap();
    assert_eq!(identity.signing_key_type(), SigningKeyType::DsaSha1);
    assert_eq!(identity.signing_public_key().unwrap().len(), 128);

    // Two extended bytes give a signing type but no crypto type: the crypto type
    // defaults to ElGamal, as the reference only reads it when length >= 4.
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&[0u8; 387]);
    bytes[384] = CERTIFICATE_TYPE_KEY;
    bytes[385] = 0;
    bytes[386] = 2;
    bytes.extend_from_slice(&[0, 7]);
    let (identity, _) = IdentityEx::from_bytes(&bytes).unwrap();
    assert_eq!(
        identity.signing_key_type(),
        SigningKeyType::EdDsaSha512Ed25519
    );
    assert_eq!(identity.crypto_key_type(), CryptoKeyType::ElGamal);
    assert_eq!(identity.signing_public_key().unwrap().len(), 32);
}

#[test]
fn rsa_identity_types_expect_full_modulus_material() {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&[0u8; 387]);
    bytes[384] = CERTIFICATE_TYPE_KEY;
    bytes[385] = 0;
    bytes[386] = 4;
    bytes.extend_from_slice(&[0, 4, 0, 4]); // RSA-SHA256-2048, X25519
    let (identity, _) = IdentityEx::from_bytes(&bytes).unwrap();
    assert_eq!(identity.signing_key_type(), SigningKeyType::RsaSha256_2048);
    assert_eq!(SigningKeyType::RsaSha256_2048.public_key_len(), Some(256));
    assert_eq!(
        identity.signing_public_key().unwrap_err(),
        IdentityError::MissingExtendedKeyMaterial
    );
    assert_eq!(
        identity.verify(b"x", &[0u8; 256]),
        Err(IdentityError::MissingExtendedKeyMaterial)
    );
}

#[test]
fn identity_buffer_len_matches_the_certificate_length() {
    let null = standard_bytes().to_vec();
    assert_eq!(identity_buffer_len(&null), Some(387));

    let mut extended = null.clone();
    extended[384] = CERTIFICATE_TYPE_KEY;
    extended[385] = 0;
    extended[386] = 4;
    extended.extend_from_slice(&[0, 7, 0, 4]);
    assert_eq!(identity_buffer_len(&extended), Some(391));
    // Promised length beyond the buffer, and a too-short buffer, are `None`.
    assert_eq!(identity_buffer_len(&extended[..390]), None);
    assert_eq!(identity_buffer_len(&extended[..100]), None);
}

#[test]
fn base64_round_trip_matches_the_reference_alphabet() {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&[0x11u8; 256]);
    bytes.extend_from_slice(&[0x22u8; 96]);
    bytes.extend_from_slice(&[0x33u8; 32]);
    bytes.extend_from_slice(&[CERTIFICATE_TYPE_KEY, 0, 4]);
    bytes.extend_from_slice(&[0, 7, 0, 4]);
    let (identity, _) = IdentityEx::from_bytes(&bytes).unwrap();

    let encoded = identity.to_base64().unwrap();
    assert_eq!(encoded.len(), 524);
    let (decoded, _) = IdentityEx::from_base64(&encoded).unwrap();
    assert_eq!(decoded.to_bytes(), bytes);
    assert_eq!(decoded.ident_hash(), identity.ident_hash());
    assert!(IdentityEx::from_base64("not!base64").is_err());
}

#[test]
fn unknown_signing_and_crypto_types_are_preserved() {
    assert_eq!(SigningKeyType::from_u16(99), SigningKeyType::Unknown(99));
    assert_eq!(SigningKeyType::Unknown(99).as_u16(), 99);
    assert_eq!(CryptoKeyType::from_u16(99), CryptoKeyType::Unknown(99));
    assert_eq!(CryptoKeyType::Unknown(99).as_u16(), 99);
    assert!(!SigningKeyType::Unknown(99).has_approved_verifier());
    assert_eq!(
        SigningKeyType::EdDsaSha512Ed25519Ph.public_key_len(),
        Some(32)
    );
    assert!(SigningKeyType::EdDsaSha512Ed25519Ph.has_approved_verifier());
    assert!(SigningKeyType::GostR3410CryptoProA.has_approved_verifier());
    assert!(SigningKeyType::GostR3410Tc26A512.has_approved_verifier());
    assert_eq!(
        SigningKeyType::GostR3410CryptoProA.public_key_len(),
        Some(64)
    );
    assert_eq!(SigningKeyType::GostR3410Tc26A512.signature_len(), Some(128));
}

#[test]
fn ed25519ph_identity_verifies_prehashed_signatures() {
    use ghosts_i2p_crypto::modern::ed25519::Ed25519Private;
    let seed: [u8; 32] = std::array::from_fn(|i| {
        u8::from_str_radix(
            &"833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42"[2 * i..2 * i + 2],
            16,
        )
        .unwrap()
    });
    let private = Ed25519Private::from_seed(&seed);
    let public = private.public_key().as_bytes();
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&[0u8; 352]);
    bytes.extend_from_slice(&public);
    bytes.extend_from_slice(&[CERTIFICATE_TYPE_KEY, 0, 4]);
    bytes.extend_from_slice(&[0, 8, 0, 4]);
    let (identity, _) = IdentityEx::from_bytes(&bytes).unwrap();
    let signature = private.sign_ph(b"abc");
    let expected: [u8; 64] = {
        let hex = "98a70222f0b8121aa9d30f813d683f809e462b469c7ff87639499bb94e6dae4131f85042463c2a355a2003d062adf5aaa10b8c61e636062aaad11c2a26083406";
        std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
    };
    assert_eq!(signature, expected);
    assert!(identity.verify(b"abc", &signature).unwrap());
    assert!(!identity.verify(b"abd", &signature).unwrap());
    let pure = private.sign(b"abc");
    assert!(!identity.verify(b"abc", &pure).unwrap());
}
