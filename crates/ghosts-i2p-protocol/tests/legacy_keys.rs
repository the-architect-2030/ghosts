use ghosts_i2p_crypto::ecdsa::{Curve, EcdsaPublicKey};
use ghosts_i2p_protocol::identity::{
    CryptoKeyType, KeyRole, LegacyKeysError, LegacyPrivateKeys, SigningKeyType,
};

#[test]
fn legacy_signing_keys_roundtrip_and_verify_for_all_types() {
    for signing in [
        SigningKeyType::DsaSha1,
        SigningKeyType::EcdsaSha256P256,
        SigningKeyType::EcdsaSha384P384,
        SigningKeyType::EcdsaSha512P521,
        SigningKeyType::RsaSha256_2048,
        SigningKeyType::GostR3410CryptoProA,
        SigningKeyType::GostR3410Tc26A512,
    ] {
        let crypto = if signing == SigningKeyType::DsaSha1 {
            CryptoKeyType::ElGamal
        } else {
            CryptoKeyType::EciesX25519Aead
        };
        let keys = LegacyPrivateKeys::generate(KeyRole::Router, signing, crypto).unwrap();
        assert_eq!(keys.signing_type(), signing);
        assert_eq!(keys.role(), KeyRole::Router);
        let message = b"legacy identity signed payload";
        let signature = keys.sign(message).unwrap();
        assert_eq!(signature.len(), keys.signature_len());
        assert!(keys.identity().verify(message, &signature).unwrap());
        assert!(!keys.identity().verify(b"other", &signature).unwrap());
        let mut bad = signature.clone();
        bad[0] ^= 1;
        assert!(!keys.identity().verify(message, &bad).unwrap());
        assert!(
            keys.identity()
                .verify(message, &signature[..signature.len() - 1])
                .is_err()
        );

        let encoded = keys.to_bytes();
        let restored = LegacyPrivateKeys::from_bytes(KeyRole::Router, &encoded)
            .unwrap_or_else(|e| panic!("{signing:?} len {}: {e:?}", encoded.len()));
        assert_eq!(
            restored.identity().ident_hash(),
            keys.identity().ident_hash()
        );
        assert_eq!(restored.signing_type(), signing);
        assert_eq!(restored.crypto_key_type(), crypto);
        assert_eq!(restored.to_bytes().as_slice(), encoded.as_slice());
        assert_eq!(restored.sign(message).unwrap(), signature);
        let base64 = keys.to_base64().unwrap();
        let parsed = LegacyPrivateKeys::from_base64(KeyRole::Router, &base64).unwrap();
        assert_eq!(parsed.identity().ident_hash(), keys.identity().ident_hash());
    }
}

#[test]
fn legacy_offline_delegation_verifies_expires_and_rejects_tampering() {
    let master = LegacyPrivateKeys::generate(
        KeyRole::Destination,
        SigningKeyType::EcdsaSha256P256,
        CryptoKeyType::ElGamal,
    )
    .unwrap();
    let expires = 4_000_000_000u32;
    let offline = master
        .create_offline_keys(SigningKeyType::DsaSha1, expires)
        .unwrap();
    assert!(offline.is_offline());
    assert_eq!(offline.signature_len(), 40);
    let serialized = offline.to_bytes();
    let restored =
        LegacyPrivateKeys::from_bytes_at(KeyRole::Destination, &serialized, 3_999_999_999).unwrap();
    assert!(restored.is_offline());
    let message = b"offline transient signature";
    let signature = restored.sign(message).unwrap();
    assert_eq!(signature.len(), 40);
    let offline_signature = restored.offline_signature().unwrap();
    let prefix_len = 6 + SigningKeyType::DsaSha1.public_key_len().unwrap();
    let prefix = &offline_signature[..prefix_len];
    let master_signature = &offline_signature[prefix_len..];
    assert!(master.identity().verify(prefix, master_signature).unwrap());
    assert_eq!(prefix[..4], expires.to_be_bytes());
    assert_eq!(prefix[4..6], 0u16.to_be_bytes());
    assert!(master.identity().verify(&prefix[6..], &signature).is_err());
    // Expired delegation records are rejected.
    assert_eq!(
        LegacyPrivateKeys::from_bytes_at(KeyRole::Destination, &serialized, 4_000_000_001).err(),
        Some(LegacyKeysError::OfflineExpired)
    );
    // Tampering the offline signature fails verification.
    let mut bad_sig = serialized.to_vec();
    let sig_offset = bad_sig.len() - 40 - 20 - 40;
    bad_sig[sig_offset] ^= 1;
    assert_eq!(
        LegacyPrivateKeys::from_bytes_at(KeyRole::Destination, &bad_sig, 3_999_999_999).err(),
        Some(LegacyKeysError::SignatureMismatch)
    );
    // Tampering the transient private key fails public-key consistency.
    let mut bad_key = serialized.to_vec();
    let last = bad_key.len() - 1;
    bad_key[last] ^= 1;
    assert_eq!(
        LegacyPrivateKeys::from_bytes_at(KeyRole::Destination, &bad_key, 3_999_999_999).err(),
        Some(LegacyKeysError::InvalidSigningKey)
    );
    // A direct offline/master request on an offline key is rejected.
    assert_eq!(
        restored
            .create_offline_keys(SigningKeyType::DsaSha1, expires)
            .err(),
        Some(LegacyKeysError::InvalidState)
    );
}

#[test]
fn legacy_parse_rejects_truncation_suffix_tampering_and_bad_types() {
    let keys = LegacyPrivateKeys::generate(
        KeyRole::Router,
        SigningKeyType::EcdsaSha384P384,
        CryptoKeyType::EciesP256Sha256Aes256Cbc,
    )
    .unwrap();
    let encoded = keys.to_bytes();
    assert!(LegacyPrivateKeys::from_bytes(KeyRole::Router, &[]).is_err());
    for cut in [1usize, 386, encoded.len() - 1] {
        assert!(LegacyPrivateKeys::from_bytes(KeyRole::Router, &encoded[..cut]).is_err());
    }
    let mut suffixed = encoded.to_vec();
    suffixed.push(0);
    assert_eq!(
        LegacyPrivateKeys::from_bytes(KeyRole::Router, &suffixed).err(),
        Some(LegacyKeysError::Length)
    );
    let mut bad_key = encoded.to_vec();
    let last = bad_key.len() - 1;
    bad_key[last] ^= 1;
    assert_eq!(
        LegacyPrivateKeys::from_bytes(KeyRole::Router, &bad_key).err(),
        Some(LegacyKeysError::InvalidSigningKey)
    );
    assert_eq!(
        LegacyPrivateKeys::generate(
            KeyRole::Router,
            SigningKeyType::Unknown(99),
            CryptoKeyType::ElGamal
        )
        .err(),
        Some(LegacyKeysError::UnsupportedSigningKeyType(99))
    );
    assert_eq!(
        LegacyPrivateKeys::generate(
            KeyRole::Router,
            SigningKeyType::EcdsaSha256P256,
            CryptoKeyType::Unknown(99)
        )
        .err(),
        Some(LegacyKeysError::UnsupportedCryptoKeyType(99))
    );
    assert_eq!(
        LegacyPrivateKeys::generate(
            KeyRole::Router,
            SigningKeyType::DsaSha1,
            CryptoKeyType::EciesX25519Aead
        )
        .err(),
        Some(LegacyKeysError::InvalidCryptoKey)
    );
    assert!(LegacyPrivateKeys::from_base64(KeyRole::Router, "not!base64").is_err());
}

#[test]
fn generated_public_keys_match_crypto_verifiers() {
    let keys = LegacyPrivateKeys::generate(
        KeyRole::Destination,
        SigningKeyType::EcdsaSha512P521,
        CryptoKeyType::EciesX25519Aead,
    )
    .unwrap();
    let public = keys.identity().signing_public_key().unwrap();
    let key = EcdsaPublicKey::from_raw(Curve::P521, &public).unwrap();
    let signature = keys.sign(b"direct verifier").unwrap();
    assert!(key.verify_raw(b"direct verifier", &signature));
}
