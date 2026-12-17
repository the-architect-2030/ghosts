#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "../crates/ghosts-core/tests/support/storage_fixture.rs"]
mod support;
use ghosts::{engine::RouterEngine, router::Router};
use ghosts_core::{
    config::RouterConfig,
    storage::DataDir,
    time::{Monotonic, Timestamp},
    wire::MessageId,
};
use ghosts_netdb::store::{Change, Key};
use ghosts_protocol::i2np::{Format, Kind, Message};
use ghosts_transport::manager::Mode;
use support::Fixture;

#[test]
fn two_router_composition_identity_netdb_lookup_and_transport() {
    let tmp = Fixture::new();
    let config = RouterConfig::default();
    let wall = Timestamp::from_millis(10_000);
    let mono = Monotonic::from_micros(1_000_000);
    let a_dir = DataDir::create(tmp.path(), "a").unwrap();
    let b_dir = DataDir::create(tmp.path(), "b").unwrap();
    let a_router = Router::initialize(a_dir, &config, wall).unwrap();
    let b_router = Router::initialize(b_dir, &config, wall).unwrap();
    let b_id = b_router.identity();
    let b_desc = b_router.descriptor().unwrap().to_vec();
    let mut a = RouterEngine::new(a_router, &config, mono).unwrap();
    let b = RouterEngine::new(b_router, &config, mono).unwrap();
    // Validated signed RouterInfo admission and lookup ticket completion.
    assert!(matches!(
        a.admit_router(&b_desc, "192.0.2.2".parse().unwrap(), wall, mono)
            .unwrap(),
        Change::Inserted
    ));
    let key = Key::Router(ghosts_core::wire::Hash32::from_bytes(*b_id.as_bytes()));
    let ticket = a.start_lookup(key, mono).unwrap();
    assert_eq!(a.get_router(b_id, wall).unwrap(), Some(b_desc.clone()));
    assert!(a.complete_lookup(ticket, wall, mono).unwrap());
    // Transport supervisor handoff between the two identities.
    let handle = a.reserve_session(b_id, Mode::Ntcp2, mono).unwrap();
    a.establish_session(handle, b_id, mono).unwrap();
    let message = Message::new(
        Kind::Data,
        MessageId::new(7),
        Timestamp::from_millis(20_000),
        b"\0\0\0\x03abc",
    )
    .unwrap();
    a.enqueue(handle, &message, wall).unwrap();
    let (handle, frame) = a
        .next_frame(Monotonic::from_micros(1_000_000), wall)
        .unwrap()
        .unwrap();
    assert_eq!(handle.peer(), b_id);
    assert_eq!(
        Message::parse(Format::Transport, frame.bytes())
            .unwrap()
            .id()
            .value(),
        7
    );
    let a_identity = a.identity();
    a.shutdown();
    b.shutdown();
    // Reopen retains identity and can rebuild the engine.
    let resumed =
        Router::resume(DataDir::open(&tmp.path().join("a")).unwrap(), &config, wall).unwrap();
    assert_eq!(resumed.identity(), a_identity);
    let engine = RouterEngine::new(resumed, &config, mono).unwrap();
    assert_eq!(engine.identity(), a_identity);
    engine.shutdown();
}
