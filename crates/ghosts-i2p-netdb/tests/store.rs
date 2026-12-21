use ghosts_i2p_core::{
    limits::{Budget, Quota, Resource},
    time::{Monotonic, Timestamp},
    wire::{Hash32, RouterHash, TunnelId},
};
use ghosts_i2p_crypto::modern::x25519::X25519Private;
use ghosts_i2p_netdb::{requests::Requests, store::*};
use ghosts_i2p_protocol::{
    identity::{KeyRole, PrivateKeys},
    lease_set::{Lease, Publication, build_standard},
    router_info::{
        BuildAddress, BuildError, Options, build_router_info_with_reserved_policy,
        build_unpublished,
    },
};
fn ts(n: u64) -> Timestamp {
    Timestamp::from_millis(n * 1000)
}
fn budget(n: u64) -> Budget {
    Budget::root(Quota::one(Resource::Memory, n), 2).unwrap()
}
fn descriptor(keys: &PrivateKeys, t: u64) -> Vec<u8> {
    build_unpublished(keys, ts(t), 2, &Options::new()).unwrap()
}

#[test]
fn reserved_policy_controls_private_router_address_admission() {
    const KEY: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
    const IV: &str = "AgICAgICAgICAgICAgICAg==";
    let keys = PrivateKeys::generate(KeyRole::Router).unwrap();
    let mut options = Options::new();
    options.insert("host", "127.0.0.1");
    options.insert("i", IV);
    options.insert("port", "12345");
    options.insert("s", KEY);
    options.insert("v", "2");
    let address = BuildAddress {
        cost: 3,
        expires: ts(0),
        transport: "NTCP2",
        options,
    };
    assert_eq!(
        build_router_info_with_reserved_policy(
            &keys,
            ts(1),
            2,
            &Options::new(),
            std::slice::from_ref(&address),
            true,
        )
        .err(),
        Some(BuildError::InvalidAddress)
    );
    let record =
        build_router_info_with_reserved_policy(&keys, ts(1), 2, &Options::new(), &[address], false)
            .unwrap();
    let key = Key::Router(*keys.identity().ident_hash());
    let mut strict = Store::new(2, 1, budget(8192)).unwrap();
    assert_eq!(
        strict.admit(key, &record, ts(2)),
        Err(Error::InvalidAddress)
    );
    let mut local = Store::new_with_reserved_policy(2, 1, budget(8192), false).unwrap();
    assert_eq!(local.admit(key, &record, ts(2)), Ok(Change::Inserted));
}

#[test]
fn mixed_valid_and_invalid_addresses_keep_record_but_all_invalid_reject() {
    let keys = PrivateKeys::generate(KeyRole::Router).unwrap();
    let key = Key::Router(*keys.identity().ident_hash());
    let b64 = |bytes: &[u8]| {
        use ghosts_i2p_core::encoding::{Limits, base64_encode};
        let mut out = [0u8; 44];
        let n = base64_encode(
            bytes,
            &mut out,
            Limits {
                input: bytes.len(),
                output: 44,
            },
        )
        .unwrap();
        String::from_utf8(out[..n].to_vec()).unwrap()
    };
    let static_text = b64(&[1; 32]);
    let iv_text = b64(&[2; 16]);
    fn make_address<'a>(
        host: &'a str,
        port: &'a str,
        s: &'a str,
        i: &'a str,
        expires: Timestamp,
    ) -> BuildAddress<'a> {
        let mut options = Options::new();
        options.insert("host", host);
        options.insert("i", i);
        options.insert("port", port);
        options.insert("s", s);
        options.insert("v", "2");
        BuildAddress {
            cost: 3,
            expires,
            transport: "NTCP2",
            options,
        }
    }
    let valid = make_address("8.8.8.8", "12345", &static_text, &iv_text, ts(0));
    let short = make_address("8.8.4.4", "12345", &static_text, &iv_text, ts(20));
    let mixed = build_router_info_with_reserved_policy(
        &keys,
        ts(10),
        2,
        &Options::new(),
        &[valid, short],
        true,
    )
    .unwrap();
    let mut store = Store::new(2, 2, budget(8192)).unwrap();
    assert_eq!(store.admit(key, &mixed, ts(20)), Ok(Change::Inserted));
    let expired = make_address("8.8.4.4", "12345", &static_text, &iv_text, ts(20));
    let other = PrivateKeys::generate(KeyRole::Router).unwrap();
    let only_invalid = build_router_info_with_reserved_policy(
        &other,
        ts(10),
        2,
        &Options::new(),
        &[expired],
        true,
    )
    .unwrap();
    assert_eq!(
        store.admit(
            Key::Router(*other.identity().ident_hash()),
            &only_invalid,
            ts(20)
        ),
        Err(Error::InvalidAddress)
    );
}

#[test]
fn stale_conflicting_wrong_network_and_corrupt_cannot_replace() {
    let keys = PrivateKeys::generate(KeyRole::Router).unwrap();
    let key = Key::Router(*keys.identity().ident_hash());
    let mut store = Store::new(2, 1, budget(8192)).unwrap();
    let bytes = descriptor(&keys, 9);
    assert_eq!(store.admit(key, &bytes, ts(10)), Ok(Change::Inserted));
    assert_eq!(store.admit(key, &bytes, ts(10)), Ok(Change::Unchanged));
    let mut bad = descriptor(&keys, 10);
    *bad.last_mut().unwrap() ^= 1;
    let conflict = build_unpublished(&keys, ts(9), 2, &Options::from([("other", "1")])).unwrap();
    let other = build_unpublished(&keys, ts(10), 3, &Options::new()).unwrap();
    for (record, error) in [
        (bad, Error::InvalidRouter),
        (conflict, Error::Conflict),
        (other, Error::InvalidRouter),
        (descriptor(&keys, 8), Error::Stale),
        (descriptor(&keys, 131), Error::InvalidRouter),
    ] {
        assert_eq!(store.admit(key, &record, ts(10)), Err(error));
        assert_eq!(store.get(key, ts(10)).unwrap(), Some(bytes.as_slice()));
    }
    assert_eq!(
        store.admit(Key::Router(Hash32::filled(0)), &bytes, ts(10)),
        Err(Error::WrongKey)
    );
    assert_eq!(
        store.admit(key, &descriptor(&keys, 10), ts(10)),
        Ok(Change::Updated)
    );
    assert_eq!(store.get(key, ts(9)).err(), Some(Error::ClockRegression));
}

#[test]
fn router_store_capacity_supports_large_i2pd_scale_netdb() {
    let pool = Budget::root(Quota::one(Resource::Memory, 64 * 1024 * 1024), 4).unwrap();
    let capacity = MAX_ENTRIES;
    assert!(capacity >= 16_384);
    assert!(Store::new(2, capacity, pool.clone()).is_ok());
    assert!(matches!(
        Store::new(2, MAX_ENTRIES + 1, pool),
        Err(Error::Policy)
    ));
}

#[test]
fn bounded_replacement_cleanup_and_refunds() {
    let keys = PrivateKeys::generate(KeyRole::Router).unwrap();
    let key = Key::Router(*keys.identity().ident_hash());
    let bytes = descriptor(&keys, 1);
    let pool = budget(bytes.len() as u64);
    let mut store = Store::new(2, 1, pool.clone()).unwrap();
    store.admit(key, &bytes, ts(1)).unwrap();
    assert_eq!(
        store.admit(key, &descriptor(&keys, 2), ts(2)),
        Err(Error::Budget)
    );
    let other = PrivateKeys::generate(KeyRole::Router).unwrap();
    assert_eq!(
        store.admit(
            Key::Router(*other.identity().ident_hash()),
            &descriptor(&other, 2),
            ts(2)
        ),
        Err(Error::Capacity)
    );
    assert_eq!(store.get(key, ts(2)).unwrap().unwrap(), bytes);
    assert_eq!(store.clean(ts(1 + 27 * 3600)).unwrap(), 1);
    assert_eq!(pool.usage().unwrap(), Quota::ZERO);
}

#[test]
fn signed_withdrawal_and_shorter_record_prevent_replay() {
    let dest = PrivateKeys::generate(KeyRole::Destination).unwrap();
    let x = X25519Private::from_bytes(&[7; 32]);
    let key = Key::LeaseSet(*dest.identity().ident_hash());
    let set = |start, end: Option<u64>, mode| {
        let leases: Vec<_> = end
            .into_iter()
            .map(|t| Lease {
                gateway: RouterHash::from_bytes([8; 32]),
                tunnel: TunnelId::new(1),
                expires: ts(t),
            })
            .collect();
        build_standard(&dest, &x, ts(start), mode, &leases).unwrap()
    };
    let old = set(1, Some(700), Publication::Public);
    let mut store = Store::new(2, 4, budget(8192)).unwrap();
    assert_eq!(
        store.admit(key, &set(1, Some(700), Publication::Unpublished), ts(1)),
        Err(Error::PrivateLeaseSet)
    );
    store.admit(key, &old, ts(1)).unwrap();
    // The later, shorter record is still served; the older replay below is
    // rejected by publication order, not by expiry.
    store
        .admit(key, &set(2, Some(600), Publication::Public), ts(2))
        .unwrap();
    assert_eq!(store.clean(ts(5)).unwrap(), 0);
    assert!(store.get(key, ts(5)).unwrap().is_some());
    assert_eq!(store.admit(key, &old, ts(5)), Err(Error::Stale));
    assert_eq!(
        store.admit(key, &set(6, None, Publication::Public), ts(6)),
        Ok(Change::Withdrawn)
    );
    assert!(store.get(key, ts(6)).unwrap().is_none());
    assert_eq!(store.admit(key, &old, ts(7)), Err(Error::Stale));
    assert_eq!(store.clean(ts(726)).unwrap(), 1);
}

#[test]
fn lease_set_serving_stops_at_i2pd_early_eviction() {
    let dest = PrivateKeys::generate(KeyRole::Destination).unwrap();
    let x = X25519Private::from_bytes(&[9; 32]);
    let key = Key::LeaseSet(*dest.identity().ident_hash());
    let lease = Lease {
        gateway: RouterHash::from_bytes([8; 32]),
        tunnel: TunnelId::new(1),
        expires: ts(700),
    };
    // Published at 10 s with one lease ending at 700 s: the signed expiry is
    // 700 s and NetDb's 51-second early eviction stops serving at 649 s.
    let bytes = build_standard(&dest, &x, ts(10), Publication::Public, &[lease]).unwrap();
    let mut store = Store::new(2, 2, budget(8192)).unwrap();
    assert_eq!(store.admit(key, &bytes, ts(10)), Ok(Change::Inserted));
    assert!(store.get(key, ts(648)).unwrap().is_some());
    assert!(store.get(key, ts(649)).unwrap().is_none());
    assert_eq!(store.admit(key, &bytes, ts(649)), Err(Error::Stale));
    // The sequence barrier outlives serving until the replay window closes.
    assert_eq!(store.clean(ts(800)).unwrap(), 1);
}

#[test]
fn requests_complete_only_with_a_live_admitted_key() {
    let keys = PrivateKeys::generate(KeyRole::Router).unwrap();
    let key = Key::Router(*keys.identity().ident_hash());
    let mut store = Store::new(2, 2, budget(8192)).unwrap();
    let mut requests = Requests::new(RouterHash::from_bytes([1; 32]), 2).unwrap();
    let now = Monotonic::from_micros(0);
    let ticket = requests.start(key, &[], now).unwrap();
    assert!(!requests.complete(ticket, &mut store, ts(1), now).unwrap());
    store.admit(key, &descriptor(&keys, 1), ts(1)).unwrap();
    assert!(requests.complete(ticket, &mut store, ts(1), now).unwrap());
    assert!(requests.complete(ticket, &mut store, ts(1), now).is_err());
}

#[cfg(target_os = "linux")]
#[path = "../../ghosts-i2p-core/tests/support/storage_fixture.rs"]
mod fixture;
#[cfg(target_os = "linux")]
#[test]
fn cache_reload_rechecks_signatures_and_excludes_expired() {
    use ghosts_i2p_core::storage::{DataDir, RecordKey};
    let tmp = fixture::Fixture::new();
    let mut dir = DataDir::create(tmp.path(), "cache").unwrap();
    let mut store = Store::new(2, 3, budget(8192)).unwrap();
    let keys = PrivateKeys::generate(KeyRole::Router).unwrap();
    let key = Key::Router(*keys.identity().ident_hash());
    let bytes = descriptor(&keys, 1);
    store.admit(key, &bytes, ts(1)).unwrap();
    store.save_routers(&mut dir, ts(1)).unwrap();
    let load = |dir: &DataDir, now| Store::restore_routers(dir, 2, 3, budget(8192), now);
    assert_eq!(
        load(&dir, ts(2)).unwrap().get(key, ts(2)).unwrap().unwrap(),
        bytes
    );
    assert_eq!(load(&dir, ts(100000)).unwrap().resident(), 0);
    let name = RecordKey::new("router-cache").unwrap();
    let mut raw = dir.read_record(&name, 0x2201, 8192).unwrap();
    *raw.last_mut().unwrap() ^= 1;
    dir.write_record(&name, 0x2201, &raw, 8192).unwrap();
    assert_eq!(load(&dir, ts(2)).err(), Some(Error::InvalidRouter));
    for n in [0, 1, 2, 3, 35, 36, 37, raw.len() - 1] {
        dir.write_record(&name, 0x2201, &raw[..n], 8192).unwrap();
        assert!(load(&dir, ts(2)).is_err());
    }
}
