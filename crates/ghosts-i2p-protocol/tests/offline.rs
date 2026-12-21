use ghosts_i2p_core::{
    time::Timestamp,
    wire::{RouterHash, TunnelId},
};
use ghosts_i2p_crypto::{blinding::date_string, modern::x25519::X25519Private};
use ghosts_i2p_protocol::{
    identity::{B33OfflineKeys, KeyRole, OfflineError, OfflineSigningMaterial, PrivateKeys},
    lease_set::{
        AuthMethod, ClientSecret, EncryptedLeaseSet, Lease, LeaseSet, Publication, STANDARD,
        Verified, build_encrypted_offline, build_standard_offline,
    },
};

fn make_keys() -> PrivateKeys {
    PrivateKeys::generate(KeyRole::Destination).unwrap()
}
fn lease(expires: Timestamp) -> Lease {
    Lease {
        gateway: RouterHash::from_bytes([9; 32]),
        tunnel: TunnelId::new(7),
        expires,
    }
}

#[test]
fn b33_offline_keys_select_verify_and_reject_bad_records() {
    let keys = make_keys();
    let start = 1_700_000_000u64 / 86_400 * 86_400;
    let generated = B33OfflineKeys::generate(&keys, start, 3).unwrap();
    let parsed = B33OfflineKeys::parse(keys.identity(), generated.as_bytes()).unwrap();
    let date = date_string(start);
    let material = parsed
        .select(keys.identity(), &date)
        .unwrap()
        .expect("today's offline key");
    assert_eq!(material.expires.seconds(), start + 86_400);
    assert_eq!(material.offline_signature[4..6], 7u16.to_be_bytes());
    let next = date_string(start + 86_400);
    assert!(parsed.select(keys.identity(), &next).unwrap().is_some());
    let missing = date_string(start + 10 * 86_400);
    assert!(parsed.select(keys.identity(), &missing).unwrap().is_none());

    let other = make_keys();
    assert_eq!(
        B33OfflineKeys::parse(other.identity(), generated.as_bytes()).err(),
        Some(OfflineError::Identity)
    );
    let mut tampered = generated.as_bytes().to_vec();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    // Tampering only the transient seed leaves the signed delegation valid.
    assert!(
        B33OfflineKeys::parse(keys.identity(), &tampered)
            .unwrap()
            .select(keys.identity(), &date)
            .unwrap()
            .is_some()
    );
    let mut bad_signature = generated.as_bytes().to_vec();
    bad_signature[35 + 38] ^= 1;
    let bad = B33OfflineKeys::parse(keys.identity(), &bad_signature).unwrap();
    assert_eq!(
        bad.select(keys.identity(), &date).err(),
        Some(OfflineError::Signature)
    );
    let mut wrong_version = generated.as_bytes().to_vec();
    wrong_version[0] = 2;
    assert_eq!(
        B33OfflineKeys::parse(keys.identity(), &wrong_version).err(),
        Some(OfflineError::Version)
    );
    assert_eq!(
        B33OfflineKeys::parse(keys.identity(), &generated.as_bytes()[..34]).err(),
        Some(OfflineError::Length)
    );
}

#[test]
fn offline_standard_and_encrypted_leaseset_delegation_roundtrip() {
    let keys = make_keys();
    let encryption = X25519Private::from_bytes(&[3; 32]);
    let published = Timestamp::from_seconds(1_700_000_000).unwrap();
    let expires = Timestamp::from_millis(published.millis() + 300_000);
    let delegation_expires = Timestamp::from_millis(published.millis() + 3_600_000);
    let material = OfflineSigningMaterial::for_master(&keys, delegation_expires).unwrap();
    let body = build_standard_offline(
        &keys,
        &encryption,
        published,
        Publication::Public,
        &[lease(expires)],
        &material,
    )
    .unwrap();
    let parsed = LeaseSet::parse(STANDARD, &body).unwrap();
    let Verified::Active(active) = parsed.verify(published, std::time::Duration::ZERO).unwrap()
    else {
        panic!("expected active offline standard LeaseSet");
    };
    assert_eq!(active.len(), 1);
    let mut bad = body.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert!(
        LeaseSet::parse(STANDARD, &bad)
            .unwrap()
            .verify(published, std::time::Duration::ZERO)
            .is_err()
    );
    let other = make_keys();
    let wrong_master = OfflineSigningMaterial::for_master(&other, delegation_expires).unwrap();
    assert!(
        build_standard_offline(
            &keys,
            &encryption,
            published,
            Publication::Public,
            &[lease(expires)],
            &wrong_master,
        )
        .is_err()
    );

    let start = published.seconds() / 86_400 * 86_400;
    let offline = B33OfflineKeys::generate(&keys, start, 2).unwrap();
    let date = date_string(published.seconds());
    let material = offline
        .select(keys.identity(), &date)
        .unwrap()
        .expect("daily b33 key");
    let inner = build_standard_offline(
        &keys,
        &encryption,
        published,
        Publication::Public,
        &[lease(expires)],
        &OfflineSigningMaterial::for_master(&keys, delegation_expires).unwrap(),
    )
    .unwrap();
    let encrypted = build_encrypted_offline(
        &keys,
        STANDARD,
        &inner,
        published,
        &AuthMethod::Psk(vec![[5; 32]]),
        &material,
    )
    .unwrap();
    let outer = EncryptedLeaseSet::parse(&encrypted).unwrap();
    let blinded = ghosts_i2p_crypto::blinding::BlindedPublicKey::new(
        keys.identity()
            .signing_public_key()
            .unwrap()
            .try_into()
            .unwrap(),
        7,
        false,
    )
    .unwrap();
    let decrypted = outer
        .decrypt(
            &blinded,
            Some(&ClientSecret::psk([5; 32])),
            published,
            std::time::Duration::ZERO,
        )
        .unwrap();
    assert_eq!(decrypted.store_type, STANDARD);
    assert_eq!(decrypted.body, inner);
    let mut bad_outer = encrypted.clone();
    let last = bad_outer.len() - 1;
    bad_outer[last] ^= 1;
    assert!(
        EncryptedLeaseSet::parse(&bad_outer)
            .unwrap()
            .verify_outer(published, std::time::Duration::ZERO)
            .is_err()
    );
}
