#![cfg(target_os = "linux")]
#[path = "../crates/ghosts-i2p-core/tests/support/storage_fixture.rs"]
mod support;
use ghosts_i2p::router::{Error, Router};
use ghosts_i2p_core::{
    config::RouterConfig,
    storage::{DataDir, RecordKey, StorageError},
    time::Timestamp,
};
use ghosts_i2p_protocol::router_info::RouterInfo;
use std::time::Duration;
use support::Fixture;
use zeroize::Zeroizing;
fn ts(ms: u64) -> Timestamp {
    Timestamp::from_millis(ms)
}
#[test]
fn bandwidth_capability_classes_follow_i2pd_mapping_and_update_descriptor() {
    use ghosts_i2p_core::config::Bandwidth;
    let tmp = Fixture::new();
    for (kbps, expected) in [
        (1u32, "KU"),
        (12, "KU"),
        (13, "LU"),
        (32, "LU"),
        (48, "LU"),
        (49, "MU"),
        (64, "MU"),
        (65, "NU"),
        (128, "NU"),
        (129, "OU"),
        (256, "OU"),
        (257, "PU"),
        (2048, "PU"),
        (2049, "XU"),
    ] {
        let config = RouterConfig {
            bandwidth: Bandwidth::Limited(kbps),
            floodfill: false,
            ..RouterConfig::default()
        };
        let name = format!("caps-{kbps}");
        let router = Router::initialize(
            DataDir::create(tmp.path(), &name).unwrap(),
            &config,
            ts(1000),
        )
        .unwrap();
        let info = RouterInfo::parse(router.descriptor().unwrap()).unwrap();
        assert_eq!(info.capabilities(), Some(expected), "kbps={kbps}");
    }
    let floodfill_low = RouterConfig {
        bandwidth: Bandwidth::Limited(32),
        floodfill: true,
        ..RouterConfig::default()
    };
    let router = Router::initialize(
        DataDir::create(tmp.path(), "caps-floodfill-low").unwrap(),
        &floodfill_low,
        ts(1000),
    )
    .unwrap();
    assert_eq!(
        RouterInfo::parse(router.descriptor().unwrap())
            .unwrap()
            .capabilities(),
        Some("OfU")
    );

    let config = RouterConfig {
        floodfill: false,
        ..RouterConfig::default()
    };
    let mut router = Router::initialize(
        DataDir::create(tmp.path(), "caps-update").unwrap(),
        &config,
        ts(1000),
    )
    .unwrap();
    assert_eq!(
        RouterInfo::parse(router.descriptor().unwrap())
            .unwrap()
            .capabilities(),
        Some("LU")
    );
    assert!(
        router
            .set_bandwidth(Bandwidth::Limited(2048), ts(2000))
            .unwrap()
    );
    assert_eq!(
        RouterInfo::parse(router.descriptor().unwrap())
            .unwrap()
            .capabilities(),
        Some("PU")
    );
    assert_eq!(
        router.set_bandwidth(Bandwidth::Limited(2048), ts(2001)),
        Ok(false)
    );
    assert!(
        router
            .set_bandwidth(Bandwidth::Unlimited, ts(3000))
            .unwrap()
    );
    assert_eq!(
        RouterInfo::parse(router.descriptor().unwrap())
            .unwrap()
            .capabilities(),
        Some("XU")
    );
}

#[test]
fn exclusive_restart_refresh_and_network_continuity() {
    let tmp = Fixture::new();
    let dir = DataDir::create(tmp.path(), "store").unwrap();
    let path = dir.root().to_owned();
    let config = RouterConfig::default();
    let mut router = Router::initialize(dir, &config, ts(1000)).unwrap();
    assert!(matches!(DataDir::open(&path), Err(StorageError::Locked)));
    let first = router.descriptor().unwrap().to_vec();
    let identity = router.identity();
    assert_eq!(router.refresh(ts(1000)), Ok(false));
    assert_eq!(router.refresh(ts(999)), Err(Error::ClockRegression));
    assert_eq!(router.descriptor().unwrap(), first);
    assert_eq!(router.refresh(ts(2000)), Ok(true));
    let second = router.descriptor().unwrap().to_vec();
    assert_ne!(first, second);
    router.shutdown();
    assert_eq!(
        Router::initialize(DataDir::open(&path).unwrap(), &config, ts(3000)).err(),
        Some(Error::Storage(StorageError::AlreadyExists))
    );
    assert_eq!(
        Router::resume(DataDir::open(&path).unwrap(), &config, ts(1999)).err(),
        Some(Error::ClockRegression)
    );
    let wrong = RouterConfig {
        network_id: 3,
        ..RouterConfig::default()
    };
    assert_eq!(
        Router::resume(DataDir::open(&path).unwrap(), &wrong, ts(3000)).err(),
        Some(Error::InvalidNetwork)
    );
    let router = Router::resume(DataDir::open(&path).unwrap(), &config, ts(3000)).unwrap();
    assert_eq!(router.identity(), identity);
    assert_eq!(router.descriptor().unwrap(), second);
    let ri = RouterInfo::parse(&second).unwrap();
    ri.verify_envelope(2, ts(2000), Duration::ZERO, Duration::ZERO)
        .unwrap();
    assert_eq!(ri.identity().ident_hash().as_bytes(), identity.as_bytes());
    router.shutdown();
}

#[test]
fn missing_and_corrupt_files_never_regenerate() {
    let tmp = Fixture::new();
    let dir = DataDir::create(tmp.path(), "store").unwrap();
    let path = dir.root().to_owned();
    let cfg = RouterConfig::default();
    assert!(Router::resume(dir, &cfg, ts(1)).is_err());
    let file = path.join("router-state");
    assert!(!file.exists());
    Router::initialize(DataDir::open(&path).unwrap(), &cfg, ts(1))
        .unwrap()
        .shutdown();
    std::fs::write(&file, b"broken").unwrap();
    assert!(Router::resume(DataDir::open(&path).unwrap(), &cfg, ts(2)).is_err());
    assert!(Router::initialize(DataDir::open(&path).unwrap(), &cfg, ts(2)).is_err());
    assert_eq!(std::fs::read(&file).unwrap(), b"broken");
}

#[test]
fn valid_storage_checksum_does_not_authorize_mixed_snapshots() {
    let tmp = Fixture::new();
    let cfg = RouterConfig::default();
    let init = |name: &str| {
        let dir = DataDir::create(tmp.path(), name).unwrap();
        let path = dir.root().to_owned();
        let router = Router::initialize(dir, &cfg, ts(1)).unwrap();
        let descriptor = router.descriptor().unwrap().to_vec();
        router.shutdown();
        (path, descriptor)
    };
    let (path, first) = init("one");
    let (_, other) = init("two");
    let key = RecordKey::new("router-state").unwrap();
    let mut store = DataDir::open(&path).unwrap();
    let mut bytes = Zeroizing::new(store.read_record(&key, 0x2001, 4600).unwrap());
    let pos = bytes.len() - first.len();
    bytes[pos..].copy_from_slice(&other);
    store.write_record(&key, 0x2001, &bytes, 4600).unwrap();
    drop(store);
    assert_eq!(
        Router::resume(DataDir::open(&path).unwrap(), &cfg, ts(1)).err(),
        Some(Error::IdentityMismatch)
    );
    bytes[pos..].copy_from_slice(&first);
    *bytes.last_mut().unwrap() ^= 1;
    DataDir::open(&path)
        .unwrap()
        .write_record(&key, 0x2001, &bytes, 4600)
        .unwrap();
    assert_eq!(
        Router::resume(DataDir::open(&path).unwrap(), &cfg, ts(1)).err(),
        Some(Error::InvalidRecord)
    );
}

#[test]
fn reservedrange_false_allows_private_loopback_router_addresses() {
    use ghosts_i2p_core::encoding::{Limits, base64_encode};
    use ghosts_i2p_protocol::router_info::{BuildAddress, Options};
    let b64 = |bytes: &[u8]| {
        let mut out = [0u8; 44];
        let n = base64_encode(
            bytes,
            &mut out,
            Limits {
                input: 32,
                output: 44,
            },
        )
        .unwrap();
        String::from_utf8(out[..n].to_vec()).unwrap()
    };
    let tmp = Fixture::new();
    let dir = DataDir::create(tmp.path(), "reserved-range").unwrap();
    let path = dir.root().to_owned();
    let config = RouterConfig {
        reservedrange: false,
        ..RouterConfig::default()
    };
    let mut router = Router::initialize(dir, &config, ts(1000)).unwrap();
    let static_text = b64(&[1; 32]);
    let iv_text = b64(&[2; 16]);
    let mut options = Options::new();
    options.insert("host", "127.0.0.1");
    options.insert("i", iv_text.as_str());
    options.insert("port", "12345");
    options.insert("s", static_text.as_str());
    options.insert("v", "2");
    let addresses = [BuildAddress {
        cost: 3,
        expires: ts(0),
        transport: "NTCP2",
        options,
    }];
    assert_eq!(
        router.update(&addresses, &Options::new(), ts(2000)),
        Ok(true)
    );
    let descriptor = router.descriptor().unwrap().to_vec();
    let info = RouterInfo::parse(&descriptor).unwrap();
    assert!(info.addresses()[0].check(ts(2000)).is_err());
    assert!(
        info.addresses()[0]
            .check_with_reserved_policy(ts(2000), false)
            .is_ok()
    );
    router.shutdown();
    let router = Router::resume(DataDir::open(&path).unwrap(), &config, ts(3000)).unwrap();
    router.shutdown();
    let strict = RouterConfig::default();
    assert_eq!(
        Router::resume(DataDir::open(&path).unwrap(), &strict, ts(3000)).err(),
        Some(Error::InvalidRecord)
    );
}

#[test]
fn address_updates_resign_persist_and_resume() {
    use ghosts_i2p_core::config::RouterConfig;
    use ghosts_i2p_core::encoding::{Limits, base64_encode};
    use ghosts_i2p_protocol::router_info::{BuildAddress, Options};
    let b64 = |bytes: &[u8]| {
        let mut out = [0u8; 44];
        let n = base64_encode(
            bytes,
            &mut out,
            Limits {
                input: 32,
                output: 44,
            },
        )
        .unwrap();
        String::from_utf8(out[..n].to_vec()).unwrap()
    };
    let tmp = Fixture::new();
    let dir = DataDir::create(tmp.path(), "store").unwrap();
    let path = dir.root().to_owned();
    let cfg = RouterConfig::default();
    let mut router = Router::initialize(dir, &cfg, ts(1000)).unwrap();
    let identity = router.identity();
    let static_text = b64(&[1; 32]);
    let intro_text = b64(&[3; 32]);
    let mut options = Options::new();
    options.insert("host", "8.8.8.8");
    options.insert("i", intro_text.as_str());
    options.insert("port", "12345");
    options.insert("s", static_text.as_str());
    options.insert("v", "2");
    let addresses = [BuildAddress {
        cost: 3,
        expires: ts(0),
        transport: "SSU2",
        options,
    }];
    assert_eq!(
        router.update(&addresses, &Options::new(), ts(1000)),
        Err(Error::ClockRegression)
    );
    assert_eq!(
        router.update(&addresses, &Options::new(), ts(2000)),
        Ok(true)
    );
    let descriptor = router.descriptor().unwrap().to_vec();
    let info = RouterInfo::parse(&descriptor).unwrap();
    info.verify_envelope(2, ts(2000), Duration::ZERO, Duration::ZERO)
        .unwrap();
    assert_eq!(info.addresses().len(), 1);
    assert!(info.addresses()[0].check(ts(2000)).is_ok());
    assert_eq!(
        router.update(&addresses, &Options::new(), ts(2000)),
        Ok(false)
    );
    assert_eq!(
        router.update(&addresses, &Options::new(), ts(1999)),
        Err(Error::ClockRegression)
    );
    router.shutdown();
    let router = Router::resume(DataDir::open(&path).unwrap(), &cfg, ts(3000)).unwrap();
    assert_eq!(router.identity(), identity);
    assert_eq!(router.descriptor().unwrap(), descriptor);
    router.shutdown();
}

#[test]
fn family_claim_properties_persist_refresh_and_clear() {
    let tmp = Fixture::new();
    let dir = DataDir::create(tmp.path(), "family-router").unwrap();
    let path = dir.root().to_owned();
    let cfg = RouterConfig::default();
    let mut router = Router::initialize(dir, &cfg, ts(1000)).unwrap();
    assert_eq!(
        router.ensure_family_claim(Some("alpha"), None, ts(1000)),
        Err(Error::InvalidRecord)
    );
    assert_eq!(
        router.ensure_family_claim(None, Some("sig"), ts(1000)),
        Err(Error::InvalidRecord)
    );
    assert_eq!(
        router.ensure_family_claim(Some("alpha"), Some("sig-value"), ts(1000)),
        Ok(true)
    );
    assert_eq!(
        router.ensure_family_claim(Some("alpha"), Some("sig-value"), ts(1100)),
        Ok(false)
    );
    let info = RouterInfo::parse(router.descriptor().unwrap()).unwrap();
    assert_eq!(info.family(), Some("alpha"));
    assert_eq!(info.family_signature(), Some("sig-value"));
    assert_eq!(router.refresh(ts(2000)), Ok(true));
    let refreshed = RouterInfo::parse(router.descriptor().unwrap()).unwrap();
    assert_eq!(refreshed.family(), Some("alpha"));
    assert_eq!(refreshed.family_signature(), Some("sig-value"));
    router.shutdown();
    let mut router = Router::resume(DataDir::open(&path).unwrap(), &cfg, ts(3000)).unwrap();
    let resumed = RouterInfo::parse(router.descriptor().unwrap()).unwrap();
    assert_eq!(resumed.family(), Some("alpha"));
    assert_eq!(router.ensure_family_claim(None, None, ts(3000)), Ok(true));
    let cleared = RouterInfo::parse(router.descriptor().unwrap()).unwrap();
    assert_eq!(cleared.family(), None);
    assert_eq!(cleared.family_signature(), None);
    router.shutdown();
}
