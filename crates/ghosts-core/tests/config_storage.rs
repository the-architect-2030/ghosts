#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "support/storage_fixture.rs"]
mod support;
use ghosts_core::config::*;
use ghosts_core::storage::*;
use support::Fixture;

#[test]
fn stored_configurations_prepare_offline_snapshots_without_rewriting_inputs() {
    let fixture = Fixture::new();
    let mut store = DataDir::create(fixture.path(), "store").unwrap();
    let main = RecordKey::new("main.conf").unwrap();
    let tunnels = RecordKey::new("tunnels.conf").unwrap();
    let text =
        b"[irc]\ntype=client\nport=6668\ndestination=irc.example.i2p\ni2p.streaming.profile=2";
    store
        .write_record(&main, MAIN_CONFIG_KIND, b"port=1234", 1024)
        .unwrap();
    store
        .write_record(&tunnels, TUNNEL_CONFIG_KIND, text, 1024)
        .unwrap();
    let snapshot = ConfigurationSnapshot::load_from_store(
        &store,
        &main,
        std::slice::from_ref(&tunnels),
        &["--port=4321"],
        ParseLimits::default(),
    )
    .unwrap();
    assert_eq!(snapshot.router.port, 4321);
    assert_eq!(snapshot.tunnels[0].destination_options.profile, 2);
    assert_eq!(
        store.read_record(&main, MAIN_CONFIG_KIND, 1024).unwrap(),
        b"port=1234"
    );
    let previous = snapshot.clone();
    store
        .write_record(&main, MAIN_CONFIG_KIND, &[0xff], 1024)
        .unwrap();
    assert_eq!(
        ConfigurationSnapshot::load_from_store(
            &store,
            &main,
            &[tunnels],
            &[],
            ParseLimits::default()
        )
        .unwrap_err(),
        SnapshotError::InvalidUtf8
    );
    assert_eq!(snapshot, previous);
}

#[test]
fn loader_reports_storage_kind_corruption_and_combined_budget_failures() {
    let fixture = Fixture::new();
    let mut store = DataDir::create(fixture.path(), "store").unwrap();
    let key = RecordKey::new("config").unwrap();
    store
        .write_record(&key, TUNNEL_CONFIG_KIND, b"port=1234", 32)
        .unwrap();
    assert!(matches!(
        ConfigurationSnapshot::load_from_store(&store, &key, &[], &[], ParseLimits::default()),
        Err(SnapshotError::Storage(StorageError::WrongKind))
    ));
    store
        .write_record(&key, MAIN_CONFIG_KIND, b"port=1234", 32)
        .unwrap();
    let limits = ParseLimits {
        bytes: 8,
        ..ParseLimits::default()
    };
    assert!(ConfigurationSnapshot::load_from_store(&store, &key, &[], &[], limits).is_err());
    let limits = ParseLimits {
        bytes: 9,
        ..ParseLimits::default()
    };
    assert_eq!(
        ConfigurationSnapshot::load_from_store(&store, &key, &[], &["--port=1"], limits)
            .unwrap_err(),
        SnapshotError::Config(ConfigError::Limit)
    );
    std::fs::write(store.root().join("config"), b"corrupt").unwrap();
    assert!(matches!(
        ConfigurationSnapshot::load_from_store(&store, &key, &[], &[], ParseLimits::default()),
        Err(SnapshotError::Storage(StorageError::Corrupt))
    ));
}
