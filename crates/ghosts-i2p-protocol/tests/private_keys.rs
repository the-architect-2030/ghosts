use ghosts_i2p_protocol::identity::{
    CryptoKeyType, KeyRole, PrivateKeys, PrivateKeysError as Error,
};
use zeroize::Zeroizing;

fn hex(s: &str) -> [u8; 32] {
    std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
}

// RFC 8032 test 1 and RFC 7748 Alice, placed at independent i2pd offsets.
fn fixture() -> [u8; 455] {
    let mut data = [0xab; 455];
    data[352..384].copy_from_slice(&hex(
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    ));
    data[384..391].copy_from_slice(&[5, 0, 4, 0, 7, 0, 4]);
    data[391..423].copy_from_slice(&hex(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    ));
    data[423..].copy_from_slice(&hex(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    ));
    data
}

#[test]
fn independent_destination_hash_and_opaque_slot_survive_import() {
    let data = fixture();
    let keys = PrivateKeys::from_bytes(KeyRole::Destination, &data).unwrap();
    // sha256sum of the 391-byte public prefix.
    assert_eq!(
        keys.identity().ident_hash().as_bytes(),
        &hex("309a1aabf0104b05171018f29a766528757a7407400359d496fb58d50fd0fa51")
    );
    let mut out = [0; 455];
    keys.write_secret(&mut out);
    assert!(out == data);
    assert_eq!(
        PrivateKeys::from_bytes(KeyRole::Router, &data).err(),
        Some(Error::EncryptionKeyMismatch)
    );
    let mut router = data;
    router[..32].copy_from_slice(&hex(
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
    ));
    PrivateKeys::from_bytes(KeyRole::Router, &router).unwrap();
}

#[test]
fn generated_keys_preserve_identity_and_signatures() {
    for role in [KeyRole::Destination, KeyRole::Router] {
        let keys = PrivateKeys::generate(role).unwrap();
        let mut bytes = Zeroizing::new([0; 455]);
        keys.write_secret(&mut bytes);
        let restored = PrivateKeys::from_bytes(role, &bytes[..]).unwrap();
        assert_eq!(restored.role(), role);
        assert_eq!(
            restored.identity().ident_hash(),
            keys.identity().ident_hash()
        );
        assert!(
            keys.identity()
                .verify(b"payload", &restored.sign(b"payload"))
                .unwrap()
        );
        if role == KeyRole::Destination {
            assert!(
                bytes[..352]
                    .as_chunks::<32>()
                    .0
                    .iter()
                    .all(|b| b == &bytes[..32])
            );
        }
    }
}

#[test]
fn reject_truncations_suffixes_offline_and_mismatched_signing_keys() {
    let data = fixture();
    let error = |b: &[u8]| PrivateKeys::from_bytes(KeyRole::Destination, b).err();
    for end in 0..455 {
        assert_eq!(error(&data[..end]), Some(Error::Length));
    }
    assert_eq!(error(&[0; 456]), Some(Error::Length));
    for i in 384..389 {
        let mut bad = data;
        bad[i] ^= 1;
        assert_eq!(error(&bad), Some(Error::UnsupportedCertificate));
    }
    let mut bad_crypto = data;
    bad_crypto[389] = 0;
    bad_crypto[390] = 9;
    assert_eq!(error(&bad_crypto), Some(Error::UnsupportedCertificate));
    let mut bad = data;
    bad[423] ^= 1;
    assert_eq!(error(&bad), Some(Error::SigningKeyMismatch));
    bad[423..].fill(0);
    assert_eq!(error(&bad), Some(Error::OfflineSigningKey));
}

#[test]
fn hybrid_crypto_key_types_roundtrip_with_same_x25519_key() {
    for crypto in [
        CryptoKeyType::EciesX25519Aead,
        CryptoKeyType::EciesMlKem512X25519Aead,
        CryptoKeyType::EciesMlKem768X25519Aead,
        CryptoKeyType::EciesMlKem1024X25519Aead,
    ] {
        for role in [KeyRole::Destination, KeyRole::Router] {
            let keys = PrivateKeys::generate_with_crypto(role, crypto).unwrap();
            assert_eq!(keys.crypto_key_type(), crypto);
            let mut bytes = Zeroizing::new([0; 455]);
            keys.write_secret(&mut bytes);
            let restored = PrivateKeys::from_bytes(role, &bytes[..]).unwrap();
            assert_eq!(restored.crypto_key_type(), crypto);
            assert_eq!(
                restored.identity().ident_hash(),
                keys.identity().ident_hash()
            );
            assert_eq!(
                restored.identity().crypto_key_type().ml_kem_variant(),
                crypto.ml_kem_variant()
            );
            assert!(
                restored
                    .identity()
                    .verify(b"hybrid", &restored.sign(b"hybrid"))
                    .unwrap()
            );
        }
    }
    assert_eq!(
        PrivateKeys::generate_with_crypto(KeyRole::Router, CryptoKeyType::ElGamal).err(),
        Some(Error::UnsupportedCertificate)
    );
}
