#![cfg(target_os = "linux")]
#[path = "support/storage_fixture.rs"]
mod support;

use ghosts_i2p_core::storage::*;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::process::{Command, Stdio};
use support::Fixture;

#[test]
fn new_private_store_is_locked_persistent_and_round_trips_after_reopen() {
    let fixture = Fixture::new();
    let mut store = DataDir::create(fixture.path(), "store").unwrap();
    let root = store.root().to_owned();
    assert_eq!(fs::metadata(&root).unwrap().mode() & 0o777, 0o700);
    assert!(matches!(DataDir::open(&root), Err(StorageError::Locked)));
    let key = RecordKey::new("keys").unwrap();
    store.write_record(&key, 7, b"secret-test", 100).unwrap();
    assert_eq!(
        fs::metadata(root.join("keys")).unwrap().mode() & 0o777,
        0o600
    );
    assert_eq!(store.read_record(&key, 7, 100).unwrap(), b"secret-test");
    assert!(store.read_record(&key, 7, 3).is_err());
    assert!(store.read_record(&key, 8, 100).is_err());
    let lock_inode = fs::metadata(root.join(".ghosts-i2p-lock")).unwrap().ino();
    drop(store);
    let store = DataDir::open(&root).unwrap();
    assert_eq!(store.read_record(&key, 7, 100).unwrap(), b"secret-test");
    assert_eq!(
        fs::metadata(root.join(".ghosts-i2p-lock")).unwrap().ino(),
        lock_inode
    );
    assert!(!format!("{store:?}").contains(root.to_str().unwrap()));
}

#[test]
fn creation_and_open_never_adopt_or_modify_an_existing_foreign_directory() {
    let fixture = Fixture::new();
    let foreign = fixture.path().join("i2pd");
    fs::create_dir(&foreign).unwrap();
    fs::set_permissions(&foreign, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(foreign.join("router.keys"), b"original-test-keys").unwrap();
    assert!(matches!(
        DataDir::create(fixture.path(), "i2pd"),
        Err(StorageError::AlreadyExists)
    ));
    assert!(matches!(
        DataDir::open(&foreign),
        Err(StorageError::NotGhostsI2pDirectory)
    ));
    assert_eq!(
        fs::read(foreign.join("router.keys")).unwrap(),
        b"original-test-keys"
    );
    assert_eq!(fs::read_dir(foreign).unwrap().count(), 1);
}

#[test]
fn insecure_roots_files_and_ancestors_are_rejected_without_chmod_repairs() {
    let fixture = Fixture::new();
    let mut store = DataDir::create(fixture.path(), "store").unwrap();
    let root = store.root().to_owned();
    let key = RecordKey::new("record").unwrap();
    store.write_record(&key, 1, b"old", 32).unwrap();
    fs::set_permissions(root.join("record"), fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        store.read_record(&key, 1, 32),
        Err(StorageError::InsecurePermissions)
    ));
    assert!(matches!(
        store.write_record(&key, 1, b"new", 32),
        Err(StorageError::InsecurePermissions)
    ));
    assert_eq!(
        fs::metadata(root.join("record")).unwrap().mode() & 0o777,
        0o644
    );
    fs::set_permissions(root.join("record"), fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(
        DataDir::open(&root),
        Err(StorageError::InsecurePermissions)
    ));
    assert!(store.read_record(&key, 1, 32).is_err());
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(store.read_record(&key, 1, 32).unwrap(), b"old");
    let shared = fixture.path().join("shared");
    fs::create_dir(&shared).unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(matches!(
        DataDir::create(&shared, "no"),
        Err(StorageError::InsecurePermissions)
    ));
    assert!(!shared.join("no").exists());
}

#[test]
fn symlinks_hardlinks_and_directory_targets_cannot_redirect_io() {
    let fixture = Fixture::new();
    let mut store = DataDir::create(fixture.path(), "store").unwrap();
    let outside = fixture.path().join("outside");
    fs::write(&outside, b"untouched").unwrap();
    fs::set_permissions(&outside, fs::Permissions::from_mode(0o600)).unwrap();
    let key = RecordKey::new("link").unwrap();
    symlink(&outside, store.root().join("link")).unwrap();
    assert!(store.read_record(&key, 1, 32).is_err());
    assert!(store.write_record(&key, 1, b"new", 32).is_err());
    fs::remove_file(store.root().join("link")).unwrap();
    fs::hard_link(&outside, store.root().join("link")).unwrap();
    assert!(store.read_record(&key, 1, 32).is_err());
    assert!(store.write_record(&key, 1, b"new", 32).is_err());
    fs::remove_file(store.root().join("link")).unwrap();
    fs::create_dir(store.root().join("link")).unwrap();
    assert!(store.read_record(&key, 1, 32).is_err());
    assert!(store.write_record(&key, 1, b"new", 32).is_err());
    assert_eq!(fs::read(&outside).unwrap(), b"untouched");
    let alias = fixture.path().join("alias");
    symlink(store.root(), &alias).unwrap();
    assert!(DataDir::open(&alias).is_err());
    assert!(DataDir::create(&alias, "no").is_err());
}

#[test]
fn corruption_truncation_missing_files_and_size_bombs_are_explicit_errors() {
    let fixture = Fixture::new();
    let mut store = DataDir::create(fixture.path(), "store").unwrap();
    let key = RecordKey::new("record").unwrap();
    assert!(matches!(
        store.read_record(&key, 1, 32),
        Err(StorageError::Io(std::io::ErrorKind::NotFound))
    ));
    store.write_record(&key, 1, b"abc", 32).unwrap();
    let path = store.root().join("record");
    let original = fs::read(&path).unwrap();
    for length in 0..original.len() {
        fs::write(&path, &original[..length]).unwrap();
        assert!(store.read_record(&key, 1, 32).is_err());
    }
    fs::write(&path, &original).unwrap();
    let mut damaged = original;
    damaged[20] ^= 1;
    fs::write(&path, damaged).unwrap();
    assert!(matches!(
        store.read_record(&key, 1, 32),
        Err(StorageError::Corrupt)
    ));
    fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len((MAX_PAYLOAD + HEADER_LEN + 1) as u64)
        .unwrap();
    assert!(matches!(
        store.read_record(&key, 1, usize::MAX),
        Err(StorageError::Limit)
    ));
}

#[test]
fn record_copy_validates_before_publication_and_never_changes_source() {
    let fixture = Fixture::new();
    let mut source = DataDir::create(fixture.path(), "source").unwrap();
    let mut target = DataDir::create(fixture.path(), "target").unwrap();
    let key = RecordKey::new("record").unwrap();
    source.write_record(&key, 1, b"original", 32).unwrap();
    let path = source.root().join("record");
    let before = fs::read(&path).unwrap();
    target.copy_record_from(&path, &key, 1, 32).unwrap();
    assert_eq!(target.read_record(&key, 1, 32).unwrap(), b"original");
    assert_eq!(fs::read(&path).unwrap(), before);
    assert!(source.copy_record_from(&path, &key, 1, 32).is_err());
    source.write_record(&key, 2, b"different kind", 32).unwrap();
    assert!(target.copy_record_from(&path, &key, 1, 32).is_err());
    assert_eq!(target.read_record(&key, 1, 32).unwrap(), b"original");
}

#[test]
fn listing_is_bounded_stable_and_removal_requires_a_valid_expected_record() {
    let fixture = Fixture::new();
    let mut store = DataDir::create(fixture.path(), "store").unwrap();
    let a = RecordKey::new("a").unwrap();
    let b = RecordKey::new("b").unwrap();
    store.write_record(&b, 2, b"second", 32).unwrap();
    store.write_record(&a, 1, b"first", 32).unwrap();
    fs::write(store.root().join(".ghosts-i2p-tmp-orphan"), b"incomplete").unwrap();
    assert_eq!(store.list_records(5).unwrap(), vec![a.clone(), b.clone()]);
    assert!(matches!(store.list_records(4), Err(StorageError::Limit)));
    assert!(matches!(
        store.remove_record(&a, 2, 32),
        Err(StorageError::WrongKind)
    ));
    assert_eq!(store.read_record(&a, 1, 32).unwrap(), b"first");
    assert_eq!(store.remove_record(&a, 1, 32), Ok(true));
    assert_eq!(store.remove_record(&a, 1, 32), Ok(false));
    fs::write(store.root().join("b"), b"corrupt").unwrap();
    assert!(store.remove_record(&b, 2, 32).is_err());
    assert_eq!(fs::read(store.root().join("b")).unwrap(), b"corrupt");
    symlink("b", store.root().join("link")).unwrap();
    assert!(store.list_records(8).is_err());
}

#[test]
fn orphan_temps_are_ignored_and_root_rebinding_is_detected() {
    let fixture = Fixture::new();
    let mut store = DataDir::create(fixture.path(), "store").unwrap();
    let key = RecordKey::new("record").unwrap();
    store.write_record(&key, 1, b"old", 32).unwrap();
    fs::write(store.root().join(".ghosts-i2p-tmp-crash"), b"partial").unwrap();
    let original = store.root().to_owned();
    let moved = fixture.path().join("moved");
    fs::rename(&original, &moved).unwrap();
    let replacement = DataDir::create(fixture.path(), "store").unwrap();
    assert!(matches!(
        store.read_record(&key, 1, 32),
        Err(StorageError::UnsafeFile)
    ));
    drop(store);
    drop(replacement);
    let recovered = DataDir::open(&moved).unwrap();
    assert_eq!(recovered.read_record(&key, 1, 32).unwrap(), b"old");
    assert_eq!(
        fs::read(moved.join(".ghosts-i2p-tmp-crash")).unwrap(),
        b"partial"
    );
}

#[test]
#[ignore = "subprocess protocol; invoked only by the process-lock test"]
fn process_lock_child() {
    let root = std::env::var_os("GHOSTS_I2P_TEST_STORE").expect("explicit test root");
    let _store = DataDir::open(std::path::Path::new(&root)).unwrap();
    println!("GHOSTS_I2P_LOCK_READY");
    std::io::stdout().flush().unwrap();
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).unwrap();
}

#[test]
fn process_lock_survives_contention_and_releases_on_child_termination() {
    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let fixture = Fixture::new();
    let store = DataDir::create(fixture.path(), "store").unwrap();
    let root = store.root().to_owned();
    drop(store);
    let mut child = ChildGuard(
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "process_lock_child", "--ignored", "--nocapture"])
            .env("GHOSTS_I2P_TEST_STORE", &root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let stdout = child.0.stdout.take().unwrap();
    let mut ready = false;
    for line in BufReader::new(stdout).lines().take(16) {
        if line.unwrap().contains("GHOSTS_I2P_LOCK_READY") {
            ready = true;
            break;
        }
    }
    assert!(ready, "child never acquired test lock");
    assert!(matches!(DataDir::open(&root), Err(StorageError::Locked)));
    child.0.kill().unwrap();
    child.0.wait().unwrap();
    assert!(DataDir::open(&root).is_ok());
}

#[test]
fn rapid_reopen_during_other_thread_process_creation_does_not_retain_locks() {
    let fixture = Fixture::new();
    let store = DataDir::create(fixture.path(), "store").unwrap();
    let root = store.root().to_owned();
    drop(store);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for _ in 0..16 {
                // Only lists this Rust test executable's tests; executes no helper.
                let output = Command::new(std::env::current_exe().unwrap())
                    .arg("--list")
                    .output()
                    .unwrap();
                assert!(output.status.success());
            }
        });
        for _ in 0..128 {
            drop(DataDir::open(&root).unwrap());
        }
    });
}
