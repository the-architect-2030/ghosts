#![cfg(target_os = "linux")]
#[path = "../crates/ghosts-i2p-core/tests/support/storage_fixture.rs"]
mod support;
use ghosts_i2p::daemon::{Daemon, bind_control_socket, remove_control_socket};
use ghosts_i2p_core::{
    config::RouterConfig,
    storage::{DataDir, StorageError},
};
use std::{
    io::{Read, Write},
    os::unix::fs::DirBuilderExt,
    os::unix::net::{UnixListener, UnixStream},
    sync::{Arc, Barrier},
};
use support::Fixture;

#[test]
fn daemon_locks_identity_serves_control_and_shuts_down_cleanly() {
    let tmp = Fixture::new();
    let runtime = tmp.path().join("runtime");
    std::fs::create_dir(&runtime).unwrap();
    let config = RouterConfig::default();
    let daemon = Daemon::initialize(tmp.path(), "store", &config, None).unwrap();
    let identity = daemon.identity();
    let listener = bind_control_socket(&runtime).unwrap();
    let barrier = Arc::new(Barrier::new(2));
    let ready = barrier.clone();
    let handle = std::thread::spawn(move || {
        ready.wait();
        daemon.serve(listener, Some(2))
    });
    // The daemon owns the private store lock while running.
    assert!(matches!(
        DataDir::open(&tmp.path().join("store")),
        Err(StorageError::Locked)
    ));
    barrier.wait();
    // Give the accept loop a moment to block in incoming().
    std::thread::sleep(std::time::Duration::from_millis(30));
    let mut stream = UnixStream::connect(runtime.join("ghosts-i2p/control.sock")).unwrap();
    stream
        .write_all(
            b"{\"id\":1,\"method\":\"RouterInfo\",\"params\":{}}\n{\"id\":2,\"method\":\"RouterManager\",\"params\":{\"Shutdown\":null}}\n",
        )
        .unwrap();
    stream.shutdown(std::net::Shutdown::Write).unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    assert_eq!(response.lines().count(), 2);
    assert!(response.lines().next().unwrap().contains("\"result\""));
    assert!(response.lines().nth(1).unwrap().contains("\"error\":null"));
    let report = handle.join().unwrap().unwrap();
    assert_eq!(report.connections, 1);
    assert_eq!(report.requests, 2);
    assert!(report.shutdown_requested);
    remove_control_socket(&runtime);
    assert!(!runtime.join("ghosts-i2p/control.sock").exists());
    // Lock is released and the same identity resumes without regeneration.
    let dir = DataDir::open(&tmp.path().join("store")).unwrap();
    let resumed = Daemon::resume(dir, &config, None).unwrap();
    assert_eq!(resumed.identity(), identity);
    resumed.shutdown();
}

#[test]
fn daemon_rejects_duplicate_initialization_and_missing_store() {
    let tmp = Fixture::new();
    let config = RouterConfig::default();
    let daemon = Daemon::initialize(tmp.path(), "store", &config, None).unwrap();
    let path = tmp.path().join("store");
    assert!(matches!(DataDir::open(&path), Err(StorageError::Locked)));
    daemon.shutdown();
    assert!(matches!(
        Daemon::initialize(tmp.path(), "store", &config, None).err(),
        Some(ghosts_i2p::daemon::Error::Storage(
            StorageError::AlreadyExists
        ))
    ));
    let missing = DataDir::open(&tmp.path().join("missing")).unwrap_err();
    assert!(matches!(missing, StorageError::Io(_)));
}

#[test]
fn stale_control_socket_is_replaced_but_live_listener_is_protected() {
    let tmp = Fixture::new();
    let runtime = tmp.path().join("runtime");
    std::fs::create_dir(&runtime).unwrap();
    let dir = runtime.join("ghosts-i2p");
    let socket_path = dir.join("control.sock");
    std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    {
        let stale = UnixListener::bind(&socket_path).unwrap();
        drop(stale);
    }
    assert!(socket_path.exists());
    let listener = bind_control_socket(&runtime).unwrap();
    assert!(socket_path.exists());
    assert!(matches!(
        bind_control_socket(&runtime),
        Err(ghosts_i2p::daemon::Error::Io(std::io::ErrorKind::AddrInUse))
    ));
    drop(listener);
    remove_control_socket(&runtime);
    assert!(!socket_path.exists());
}
