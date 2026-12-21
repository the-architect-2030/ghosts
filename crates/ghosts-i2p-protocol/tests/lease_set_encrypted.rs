use ghosts_i2p_core::{
    time::Timestamp,
    wire::{RouterHash, TunnelId},
};
use ghosts_i2p_crypto::{
    blinding::{BlindedPublicKey, date_string},
    modern::x25519::X25519Private,
};
use ghosts_i2p_protocol::{
    identity::{KeyRole, PrivateKeys},
    lease_set::{
        AuthMethod, ClientSecret, EncryptedLeaseSet, Lease, LeaseSet, MetaLeaseSet, Publication,
        Verified, build_encrypted, build_standard,
    },
};
use std::time::Duration;

const PUBLISHED: Timestamp = Timestamp::from_millis(1_700_000_000_000);
fn now() -> Timestamp {
    Timestamp::from_millis(PUBLISHED.millis() + 10_000)
}
fn lease() -> Lease {
    Lease {
        gateway: RouterHash::from_bytes([3; 32]),
        tunnel: TunnelId::new(4),
        expires: Timestamp::from_millis(PUBLISHED.millis() + 300_000),
    }
}
fn standard_inner() -> (PrivateKeys, Vec<u8>, BlindedPublicKey) {
    let dest = PrivateKeys::generate(KeyRole::Destination).unwrap();
    let encryption = X25519Private::from_bytes(&[6; 32]);
    let inner = build_standard(
        &dest,
        &encryption,
        PUBLISHED,
        Publication::Public,
        &[lease()],
    )
    .unwrap();
    let pubkey: [u8; 32] = dest
        .identity()
        .signing_public_key()
        .unwrap()
        .try_into()
        .unwrap();
    let blinded = BlindedPublicKey::new(pubkey, 7, false).unwrap();
    (dest, inner, blinded)
}

#[test]
fn encrypted_no_auth_roundtrip_and_rejections() {
    let (dest, inner, blinded) = standard_inner();
    let outer = build_encrypted(&dest, 3, &inner, PUBLISHED, &AuthMethod::None).unwrap();
    let parsed = EncryptedLeaseSet::parse(&outer).unwrap();
    assert_eq!(parsed.published(), PUBLISHED);
    parsed.verify_outer(now(), Duration::ZERO).unwrap();
    let decrypted = parsed
        .decrypt(&blinded, None, now(), Duration::ZERO)
        .unwrap();
    assert_eq!(decrypted.store_type, 3);
    assert_ne!(
        decrypted.store_hash,
        *dest.identity().ident_hash().as_bytes()
    );
    let date = date_string(PUBLISHED.seconds());
    assert_eq!(decrypted.store_hash, blinded.store_hash(&date).unwrap());
    let inner_ls = decrypted.standard().unwrap();
    assert!(matches!(
        inner_ls.verify(now(), Duration::ZERO),
        Ok(Verified::Active(_))
    ));
    // Outer signature tamper rejected.
    let mut bad = outer.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert!(
        EncryptedLeaseSet::parse(&bad)
            .unwrap()
            .verify_outer(now(), Duration::ZERO)
            .is_err()
    );
    // Ciphertext tamper still fails outer signature (no unauthenticated parse).
    let mut bad = outer.clone();
    bad[50] ^= 1;
    assert!(
        EncryptedLeaseSet::parse(&bad)
            .unwrap()
            .decrypt(&blinded, None, now(), Duration::ZERO)
            .is_err()
    );
    // Wrong destination key fails blinding check.
    let other = PrivateKeys::generate(KeyRole::Destination).unwrap();
    let other_pub: [u8; 32] = other
        .identity()
        .signing_public_key()
        .unwrap()
        .try_into()
        .unwrap();
    let other_blinded = BlindedPublicKey::new(other_pub, 7, false).unwrap();
    assert!(
        parsed
            .decrypt(&other_blinded, None, now(), Duration::ZERO)
            .is_err()
    );
    // Stale/future outer checks.
    assert!(
        parsed
            .verify_outer(
                Timestamp::from_millis(PUBLISHED.millis() + 1_000_000),
                Duration::ZERO
            )
            .is_err()
    );
}

#[test]
fn encrypted_dh_and_psk_client_auth() {
    let (dest, inner, blinded) = standard_inner();
    // DH client authorization with two clients.
    let client = X25519Private::from_bytes(&[9; 32]);
    let unrelated = X25519Private::from_bytes(&[7; 32]);
    let auth = AuthMethod::Dh(vec![
        *unrelated.public_key().as_bytes(),
        *client.public_key().as_bytes(),
    ]);
    let outer = build_encrypted(&dest, 3, &inner, PUBLISHED, &auth).unwrap();
    let parsed = EncryptedLeaseSet::parse(&outer).unwrap();
    assert!(
        parsed
            .decrypt(&blinded, None, now(), Duration::ZERO)
            .is_err()
    );
    let wrong = ClientSecret::dh([8; 32]);
    assert!(
        parsed
            .decrypt(&blinded, Some(&wrong), now(), Duration::ZERO)
            .is_err()
    );
    let secret = ClientSecret::dh([9; 32]);
    let decrypted = parsed
        .decrypt(&blinded, Some(&secret), now(), Duration::ZERO)
        .unwrap();
    assert_eq!(decrypted.store_type, 3);
    let inner_ls = decrypted.standard().unwrap();
    assert!(inner_ls.verify(now(), Duration::ZERO).is_ok());

    // PSK client authorization.
    let psk = [0x5a; 32];
    let auth = AuthMethod::Psk(vec![[1; 32], psk]);
    let outer = build_encrypted(&dest, 3, &inner, PUBLISHED, &auth).unwrap();
    let parsed = EncryptedLeaseSet::parse(&outer).unwrap();
    assert!(
        parsed
            .decrypt(
                &blinded,
                Some(&ClientSecret::psk([2; 32])),
                now(),
                Duration::ZERO
            )
            .is_err()
    );
    assert!(
        parsed
            .decrypt(
                &blinded,
                Some(&ClientSecret::dh([9; 32])),
                now(),
                Duration::ZERO
            )
            .is_err()
    );
    let decrypted = parsed
        .decrypt(
            &blinded,
            Some(&ClientSecret::psk(psk)),
            now(),
            Duration::ZERO,
        )
        .unwrap();
    assert_eq!(decrypted.store_type, 3);
}

#[test]
fn meta_leaseset_parses_verifies_and_wraps_inside_encrypted() {
    let dest = PrivateKeys::generate(KeyRole::Destination).unwrap();
    let now_ts = now();
    let mut body = Vec::new();
    body.extend_from_slice(&dest.identity().to_bytes());
    body.extend_from_slice(&1_700_000_000u32.to_be_bytes());
    body.extend_from_slice(&300u16.to_be_bytes());
    body.extend_from_slice(&0u16.to_be_bytes());
    body.extend_from_slice(&0u16.to_be_bytes()); // empty properties
    body.push(2u8);
    body.extend_from_slice(&[0x44; 32]);
    body.extend_from_slice(&[0x55; 32]);
    let mut signed = vec![7u8];
    signed.extend_from_slice(&body);
    let signature = dest.sign(&signed);
    body.extend_from_slice(&signature);
    let meta = MetaLeaseSet::parse(&body).unwrap();
    meta.verify(now_ts, Duration::ZERO).unwrap();
    assert_eq!(meta.entries().len(), 2);
    assert_eq!(meta.entries()[0].as_bytes(), &[0x44; 32]);
    assert_eq!(meta.raw_bytes(), body.as_slice());
    // Duplicate entry tamper fails signature or structure.
    let mut bad = body.clone();
    bad[391 + 8 + 2 + 1 + 32..391 + 8 + 2 + 1 + 64].fill(0x44);
    assert!(MetaLeaseSet::parse(&bad).is_err());
    let pubkey: [u8; 32] = dest
        .identity()
        .signing_public_key()
        .unwrap()
        .try_into()
        .unwrap();
    let blinded = BlindedPublicKey::new(pubkey, 7, false).unwrap();
    let outer = build_encrypted(&dest, 7, &body, PUBLISHED, &AuthMethod::None).unwrap();
    let parsed = EncryptedLeaseSet::parse(&outer).unwrap();
    let decrypted = parsed
        .decrypt(&blinded, None, now_ts, Duration::ZERO)
        .unwrap();
    assert_eq!(decrypted.store_type, 7);
    let inner = decrypted.meta().unwrap();
    inner.verify(now_ts, Duration::ZERO).unwrap();
    assert_eq!(inner.entries(), meta.entries());
    // Standard accessor refuses meta content.
    assert!(decrypted.standard().is_err());
    // An inner signature tamper is not masked by the valid outer layer.
    let mut bad_inner = body.clone();
    let last = bad_inner.len() - 1;
    bad_inner[last] ^= 1;
    // Rebuild outer with tampered inner: outer signs it, inner verification must fail.
    let outer = build_encrypted(&dest, 7, &bad_inner, PUBLISHED, &AuthMethod::None).unwrap();
    let parsed = EncryptedLeaseSet::parse(&outer).unwrap();
    assert!(
        parsed
            .decrypt(&blinded, None, now_ts, Duration::ZERO)
            .is_err()
    );
    // A standard LeaseSet parser still rejects direct encrypted/meta types.
    assert!(LeaseSet::parse(5, &body).is_err());
    assert!(LeaseSet::parse(7, &body).is_err());
}

#[test]
fn independent_python_els2_no_auth_vector_decrypts() {
    // Generated outside the crate with pure-Python Ed25519/RedDSA/HKDF/ChaCha20
    // from the same specification formulas; synthetic identity seed 1..32.
    let hex_text = include_str!("fixtures/els2_noauth.hex").trim();
    let outer: Vec<u8> = (0..hex_text.len() / 2)
        .map(|i| u8::from_str_radix(&hex_text[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    let destination =
        BlindedPublicKey::from_b33("corjg6nvkyxi7zsu7fahrmis5cuyxj4qd6ctvzuvx3l6by4rbowqjfte")
            .unwrap();
    assert_eq!(
        destination.public_key(),
        &arr32("79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664")
    );
    let parsed = EncryptedLeaseSet::parse(&outer).unwrap();
    let now = Timestamp::from_millis(1_700_000_010_000);
    parsed.verify_outer(now, Duration::ZERO).unwrap();
    let decrypted = parsed
        .decrypt(&destination, None, now, Duration::ZERO)
        .unwrap();
    assert_eq!(decrypted.store_type, 3);
    assert_eq!(
        decrypted.store_hash,
        arr32("552f3a6d34fb0a7fe5522c9a632efb7cdca586b1695ba7752d7fa584cf626050")
    );
    let ls = decrypted.standard().unwrap();
    let Verified::Active(leases) = ls.verify(now, Duration::ZERO).unwrap() else {
        panic!("expected active lease set");
    };
    assert_eq!(leases.len(), 1);
    assert_eq!(leases[0].tunnel, TunnelId::new(4));
    assert_eq!(leases[0].gateway.as_bytes(), &[3; 32]);
    assert_eq!(ls.encryption_keys().len(), 1);
}

fn arr32(text: &str) -> [u8; 32] {
    let bytes: Vec<u8> = (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    bytes.try_into().unwrap()
}
