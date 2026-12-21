//! Hand-framed records; no production serializer. Times use exact wire units.
use ghosts_i2p_core::time::Timestamp;
use ghosts_i2p_crypto::modern::ed25519::Ed25519Private;
use ghosts_i2p_protocol::{
    identity::CryptoKeyType,
    lease_set::{LeaseSet, LeaseSetError as Error, MAX_RECORD_LEN, Verified},
};
use std::time::Duration;

const NOW: Timestamp = Timestamp::from_millis(1_000_000);
fn master() -> Ed25519Private {
    Ed25519Private::from_seed(&[3; 32])
}
fn transient() -> Ed25519Private {
    Ed25519Private::from_seed(&[4; 32])
}

fn destination() -> Vec<u8> {
    let mut b = vec![0xcc; 352];
    b.extend_from_slice(&master().public_key().as_bytes());
    b.extend_from_slice(&[5, 0, 4, 0, 7, 0, 4]);
    b
}
fn legacy() -> Vec<u8> {
    let mut b = destination();
    b.extend_from_slice(&[8; 256]);
    b.extend_from_slice(&[0; 32]);
    b.push(2);
    for (id, end) in [(1u32, 999999u64), (2, 1100123)] {
        b.extend_from_slice(&[5; 32]);
        b.extend_from_slice(&id.to_be_bytes());
        b.extend_from_slice(&end.to_be_bytes());
    }
    b.extend_from_slice(&master().sign(&b));
    b
}

fn standard(ends: &[u32], lifetime: u16, delegated: Option<u32>) -> Vec<u8> {
    let mut b = vec![3];
    b.extend_from_slice(&destination());
    b.extend_from_slice(&1000u32.to_be_bytes());
    b.extend_from_slice(&lifetime.to_be_bytes());
    b.extend_from_slice(&[0, if delegated.is_some() { 3 } else { 2 }]);
    let signer = if let Some(exp) = delegated {
        let k = transient();
        let start = b.len();
        b.extend_from_slice(&exp.to_be_bytes());
        b.extend_from_slice(&7u16.to_be_bytes());
        b.extend_from_slice(&k.public_key().as_bytes());
        b.extend_from_slice(&master().sign(&b[start..]));
        k
    } else {
        master()
    };
    b.extend_from_slice(b"\0\x06\x01a=\x01b;");
    b.extend_from_slice(&[2, 0, 4, 0, 32]);
    b.extend_from_slice(&[7; 32]);
    b.extend_from_slice(&[0xff, 0xff, 0, 1, 0xab]);
    b.push(ends.len() as u8);
    for (idx, end) in ends.iter().enumerate() {
        b.extend_from_slice(&[8; 32]);
        b.extend_from_slice(&(idx as u32 + 1).to_be_bytes());
        b.extend_from_slice(&end.to_be_bytes());
    }
    b.extend_from_slice(&signer.sign(&b));
    b.remove(0);
    b
}

#[test]
fn legacy_units_and_threshold_lease_filter() {
    let b = legacy();
    let ls = LeaseSet::parse(1, &b).unwrap();
    assert_eq!(ls.published(), None);
    assert_eq!(ls.expires().millis(), 1100123);
    // Legacy has no signed record expiry, so i2pd extends the last lease end.
    assert_eq!(ls.record_expiry().millis(), 1151123);
    assert_eq!(ls.encryption_keys()[0].kind, CryptoKeyType::ElGamal);
    assert_eq!(ls.leases().len(), 2);
    // At NOW the first lease ended one millisecond ago but is still inside the
    // 51-second fallback window; the preferred set has already retired it.
    let fallback = ls.non_expired_leases(NOW, true);
    assert_eq!(fallback.len(), 2);
    let preferred = ls.non_expired_leases(NOW, false);
    assert_eq!(preferred.len(), 1);
    assert_eq!(preferred[0].tunnel.value(), 2);
    assert!(ls.has_expired_leases(NOW));
    assert!(!ls.expires_soon(NOW, Duration::from_millis(151_122)));
    assert!(ls.expires_soon(NOW, Duration::from_millis(151_123)));
    let Verified::Active(live) = ls.verify(NOW, Duration::ZERO).unwrap() else {
        panic!()
    };
    assert_eq!(live.len(), 2);
    // 999,999 + 51,000 < 1,051,000, so only the second lease survives.
    let after_grace = Timestamp::from_millis(1_051_000);
    assert_eq!(ls.non_expired_leases(after_grace, true).len(), 1);
    ls.verify(Timestamp::from_millis(1_151_122), Duration::MAX)
        .unwrap();
    assert_eq!(
        ls.verify(Timestamp::from_millis(1_151_123), Duration::MAX)
            .err(),
        Some(Error::Expired)
    );
}

#[test]
fn lease_selection_orders_like_the_reference_set() {
    let mut b = destination();
    b.extend_from_slice(&[8; 256]);
    b.extend_from_slice(&[0; 32]);
    b.push(3);
    // Wire order is 9, 3, 7; LeaseCmp orders by tunnel ID.
    for (id, end) in [(9u32, 1_200_000u64), (3, 1_200_000), (7, 1_200_000)] {
        b.extend_from_slice(&[5; 32]);
        b.extend_from_slice(&id.to_be_bytes());
        b.extend_from_slice(&end.to_be_bytes());
    }
    b.extend_from_slice(&master().sign(&b));
    let ls = LeaseSet::parse(1, &b).unwrap();
    let ids: Vec<u32> = ls
        .non_expired_leases(NOW, true)
        .iter()
        .map(|lease| lease.tunnel.value())
        .collect();
    assert_eq!(ids, [3, 7, 9]);
}

#[test]
fn standard_seconds_properties_and_opaque_key() {
    let b = standard(&[1100; 16], 100, None);
    let ls = LeaseSet::parse(3, &b).unwrap();
    assert_eq!(ls.flags(), Some(2));
    assert_eq!(ls.published(), Some(NOW));
    assert_eq!(ls.expires().millis(), 1_100_000);
    assert_eq!(ls.properties().unwrap()["a"], "b");
    let keys = ls.encryption_keys();
    assert_eq!(keys[0].kind, CryptoKeyType::EciesX25519Aead);
    assert_eq!(keys[1].kind, CryptoKeyType::Unknown(65535));
    assert_eq!(keys[1].bytes, [0xab]);
    let Verified::Active(live) = ls.verify(NOW, Duration::ZERO).unwrap() else {
        panic!()
    };
    assert_eq!(live.len(), 16);
    assert_eq!(live[15].expires, ls.expires());
}

#[test]
fn both_signature_domains_and_trailing_bytes() {
    for (kind, mut b) in [(1, legacy()), (3, standard(&[1010], 10, None))] {
        let n = b.len() - 64;
        let mut wrong = Vec::new();
        if kind == 1 {
            wrong.push(1);
        }
        wrong.extend_from_slice(&b[..n]);
        b[n..].copy_from_slice(&master().sign(&wrong));
        assert_eq!(
            LeaseSet::parse(kind, &b)
                .unwrap()
                .verify(NOW, Duration::ZERO)
                .err(),
            Some(Error::InvalidSignature)
        );
        b.push(0);
        assert_eq!(LeaseSet::parse(kind, &b).err(), Some(Error::TrailingBytes));
    }
}

#[test]
fn delegated_signatures_bind_both_keys_and_expiry() {
    let b = standard(&[1100], 100, Some(1100));
    LeaseSet::parse(3, &b)
        .unwrap()
        .verify(NOW, Duration::ZERO)
        .unwrap();
    for (idx, err) in [
        (399 + 38, Error::InvalidDelegation),
        (b.len() - 1, Error::InvalidSignature),
    ] {
        let mut bad = b.clone();
        bad[idx] ^= 1;
        assert_eq!(
            LeaseSet::parse(3, &bad)
                .unwrap()
                .verify(NOW, Duration::ZERO)
                .err(),
            Some(err)
        );
    }
    for expiry in [999, 1000, 1099] {
        let short = standard(&[1100], 100, Some(expiry));
        assert_eq!(
            LeaseSet::parse(3, &short)
                .unwrap()
                .verify(NOW, Duration::ZERO)
                .err(),
            Some(Error::ExpiredDelegation)
        );
    }
}

#[test]
fn withdrawal_is_signed_and_never_active() {
    let mut b = standard(&[], 0, None);
    let record = LeaseSet::parse(3, &b).unwrap();
    assert!(matches!(
        record.verify(NOW, Duration::ZERO),
        Ok(Verified::Withdrawal)
    ));
    *b.last_mut().unwrap() ^= 1;
    assert_eq!(
        LeaseSet::parse(3, &b)
            .unwrap()
            .verify(NOW, Duration::ZERO)
            .err(),
        Some(Error::InvalidSignature)
    );
    assert_eq!(
        LeaseSet::parse(3, &standard(&[], 1, None)).err(),
        Some(Error::InvalidLifetime)
    );
}

#[test]
fn clock_and_lifetime_boundaries() {
    let b = standard(&[1100], 100, None);
    let ls = LeaseSet::parse(3, &b).unwrap();
    let early = Timestamp::from_millis(999999);
    assert_eq!(ls.verify(early, Duration::ZERO).err(), Some(Error::Future));
    ls.verify(early, Duration::from_millis(1)).unwrap();
    // `IsExpired` is a strict greater-than test, and leases keep 51 seconds of
    // fallback, so the signed expiry itself is still usable.
    ls.verify(ls.expires(), Duration::MAX).unwrap();
    assert_eq!(
        ls.verify(Timestamp::from_millis(1_100_001), Duration::MAX)
            .err(),
        Some(Error::Expired)
    );
    ls.verify(NOW, Duration::ZERO).unwrap();
    // A lease ending exactly now is inside the fallback window.
    LeaseSet::parse(3, &standard(&[1000], 1, None))
        .unwrap()
        .verify(NOW, Duration::ZERO)
        .unwrap();
    for (end, lifetime, error) in [
        (1101, 100, Error::InvalidLifetime),
        (1721, 721, Error::InvalidLifetime),
    ] {
        let b = standard(&[end], lifetime, None);
        assert_eq!(
            LeaseSet::parse(3, &b)
                .unwrap()
                .verify(NOW, Duration::ZERO)
                .err(),
            Some(error)
        );
    }
}

#[test]
fn every_short_prefix_and_unsupported_format_fails() {
    for (kind, b) in [
        (1, legacy()),
        (3, standard(&[1100], 100, None)),
        (3, standard(&[1100], 100, Some(1200))),
    ] {
        for end in 0..b.len() {
            assert!(LeaseSet::parse(kind, &b[..end]).is_err(), "{kind}/{end}");
        }
    }
    for kind in [0, 5, 7, 255] {
        assert_eq!(
            LeaseSet::parse(kind, &[]).err(),
            Some(Error::UnsupportedStoreType(kind))
        );
    }
    assert_eq!(
        LeaseSet::parse(3, &[0; MAX_RECORD_LEN + 1]).err(),
        Some(Error::Oversized)
    );
}

#[test]
fn counts_lengths_duplicate_entries_and_flags() {
    let b = standard(&[1010, 1020], 20, None);
    for (index, byte, err) in [
        (398, 6, Error::Flags),
        (398, 8, Error::Flags),
        (400, 5, Error::Properties),
        (407, 0, Error::KeyCount),
        (411, 31, Error::KeyLength),
        (449, 17, Error::LeaseCount),
        (485, 0, Error::InvalidLease),
        (525, 1, Error::DuplicateLease),
    ] {
        let mut bad = b.clone();
        bad[index] = byte;
        assert_eq!(LeaseSet::parse(3, &bad).err(), Some(err), "offset {index}");
    }
    let mut duplicate = b;
    duplicate[444..448].copy_from_slice(&[0, 4, 0, 32]);
    assert_eq!(
        LeaseSet::parse(3, &duplicate).err(),
        Some(Error::DuplicateKey)
    );
    let mut old = legacy();
    old[679] = 0;
    assert_eq!(LeaseSet::parse(1, &old).err(), Some(Error::LeaseCount));
}

#[test]
fn database_store_lease_key_binding() {
    use ghosts_i2p_core::wire::MessageId;
    use ghosts_i2p_protocol::i2np::{Error as FrameError, Kind, Message, Payload, StoreRecord};
    let record = standard(&[1010], 10, None);
    let ls = LeaseSet::parse(3, &record).unwrap();
    let mut payload = ls.identity().ident_hash().as_bytes().to_vec();
    payload.extend_from_slice(&[3, 0, 0, 0, 0]);
    payload.extend_from_slice(&record);
    let decode = |b: &[u8]| {
        let msg = Message::new(Kind::DatabaseStore, MessageId::new(7), ls.expires(), b)?;
        let Payload::Store(store) = msg.decode(NOW)? else {
            panic!()
        };
        let StoreRecord::Leases(set) = store.record else {
            panic!()
        };
        set.verify(NOW, Duration::ZERO).unwrap();
        Ok::<_, FrameError>(())
    };
    decode(&payload).unwrap();
    payload[0] ^= 1;
    assert_eq!(decode(&payload), Err(FrameError::StoreKeyMismatch));
    payload[32] = 9;
    assert_eq!(decode(&payload), Err(FrameError::UnsupportedStore(9)));
}
