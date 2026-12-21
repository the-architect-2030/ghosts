use ghosts_i2p_core::{
    time::{Monotonic, Timestamp},
    wire::{Hash32, RouterHash},
};
use ghosts_i2p_netdb::dht::*;
use std::{net::IpAddr, time::Duration};

fn peer(first: u8) -> RouterHash {
    let mut b = [0; 32];
    b[0] = first;
    RouterHash::from_bytes(b)
}
fn time(us: u64) -> Monotonic {
    Monotonic::from_micros(us)
}
fn ip(which: u8) -> IpAddr {
    IpAddr::from([192, 0, which, 1])
}
fn index() -> Table {
    Table::new(peer(0), 2, 1, Duration::from_micros(100)).unwrap()
}

#[test]
fn independent_utc_routing_vectors() {
    let h = Hash32::filled(0);
    // sha256sum of 32 NULs followed by the eight ASCII date digits.
    for (ms, next, hex) in [
        (
            0,
            false,
            "398c892ae52a287eea0bd4a043150d970fbd5c885abd69c045995c5e37410475",
        ),
        (
            86_399_999,
            true,
            "f11713cc48e5caaf696da50d1eda3767cdbbc44da7ac9b736ffff9a23c5df5eb",
        ),
        (
            86_400_000,
            false,
            "f11713cc48e5caaf696da50d1eda3767cdbbc44da7ac9b736ffff9a23c5df5eb",
        ),
        (
            1_709_164_800_000,
            false,
            "94f114a1b06055f1f2c3879698e21164cd20d10d379c43f244bb2160399f341f",
        ),
        (
            1_709_164_800_000,
            true,
            "faf0745557ef3cad784352223910f818e0f0ceee14a9ef1cb11603a0020210d6",
        ),
    ] {
        let expected: [u8; 32] =
            std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap());
        assert_eq!(
            routing_key(h, Timestamp::from_millis(ms), next)
                .unwrap()
                .as_bytes(),
            &expected
        );
    }
    assert!(routing_key(h, Timestamp::from_millis(u64::MAX), true).is_err());
}

#[test]
fn xor_order_and_256_prefix_boundaries() {
    assert_eq!(
        distance(Hash32::filled(0x57), Hash32::filled(0xaa)),
        Hash32::filled(0xfd)
    );
    assert_eq!(bucket(peer(0), peer(0)), None);
    for i in 0..256 {
        let mut bytes = [0; 32];
        bytes[i / 8] = 128 >> (i % 8);
        assert_eq!(
            bucket(peer(0), RouterHash::from_bytes(bytes)),
            Some(i as u8)
        );
    }
    let mut table = index();
    for v in [1, 2, 4, 128, 129] {
        table.observe(peer(v), ip(v), time(0)).unwrap();
    }
    let target = Hash32::from_bytes(peer(3).into_bytes());
    assert_eq!(
        table.closest(target, 3, time(1), |_| true).unwrap(),
        [peer(2), peer(1), peer(4)]
    );
    assert_eq!(
        table.closest(target, 2, time(1), |x| x != peer(2)).unwrap(),
        [peer(1), peer(4)]
    );
    assert_eq!(
        table.closest(target, 257, time(1), |_| true).err(),
        Some(Error::QueryLimit)
    );
}

#[test]
fn prefix_migration_capacity_and_expiration() {
    let mut t = index();
    assert_eq!(
        t.observe(peer(0), ip(0), time(0)),
        Err(Error::LocalIdentity)
    );
    assert_eq!(t.observe(peer(128), ip(1), time(0)), Ok(Change::Inserted));
    assert_eq!(t.observe(peer(129), ip(2), time(1)), Ok(Change::Inserted));
    assert_eq!(t.observe(peer(130), ip(3), time(2)), Err(Error::BucketFull));
    assert_eq!(
        t.observe(peer(129), ip(1), time(3)),
        Err(Error::PrefixLimit)
    );
    assert_eq!(t.observe(peer(1), ip(2), time(3)), Err(Error::PrefixLimit));
    assert_eq!(t.observe(peer(129), ip(3), time(4)), Ok(Change::Refreshed));
    assert_eq!(t.observe(peer(1), ip(2), time(4)), Ok(Change::Inserted));
    assert_eq!(t.observe(peer(130), ip(1), time(100)), Ok(Change::Inserted));
    assert_eq!(t.len(), 3);
    assert_eq!(t.maintain(time(99), 1), Err(Error::ClockRegression));
    assert_eq!(
        t.closest(Hash32::filled(0), 5, time(104), |_| true)
            .unwrap(),
        [peer(130)]
    );
    assert_eq!(t.maintain(time(104), 256).unwrap(), 2);
    assert!(t.remove(peer(130)));
    assert!(!t.remove(peer(130)));
    assert!(t.is_empty());
}

#[test]
fn mapped_networks_and_bounded_hostile_inserts() {
    let mut t = index();
    t.observe(peer(1), ip(2), time(0)).unwrap();
    assert_eq!(
        t.observe(peer(2), "::ffff:192.0.2.4".parse().unwrap(), time(0)),
        Err(Error::PrefixLimit)
    );
    t.observe(peer(4), "2001:db8:aa:1201::1".parse().unwrap(), time(0))
        .unwrap();
    assert_eq!(
        t.observe(peer(8), "2001:db8:aa:12ff::2".parse().unwrap(), time(0)),
        Err(Error::PrefixLimit)
    );
    for i in 0u16..4096 {
        let mut bytes = [0; 32];
        bytes[0] = 128;
        bytes[30..].copy_from_slice(&i.to_be_bytes());
        let _ = t.observe(RouterHash::from_bytes(bytes), ip(i as u8), time(0));
    }
    assert_eq!(t.len(), 4);
    for _ in 0..256 {
        t.maintain(time(100), 1).unwrap();
    }
    assert!(t.is_empty());
}
