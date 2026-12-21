//! Test-only owner of a freshly created private directory in the approved temp
//! area. Never adopts an existing path; cleanup is limited to this exact fixture.
use std::fs::DirBuilder;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
static SEQUENCE: AtomicU64 = AtomicU64::new(0);

pub struct Fixture(PathBuf);
impl Fixture {
    pub fn new() -> Self {
        for _ in 0..32 {
            let path = std::env::temp_dir().join(format!(
                "ghosts-i2p-storage-test-{}-{}",
                std::process::id(),
                SEQUENCE.fetch_add(1, Ordering::Relaxed)
            ));
            match DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("create fresh test fixture: {:?}", error.kind()),
            }
        }
        panic!("test fixture name attempts exhausted")
    }
    pub fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        // Only the private, exclusively created directory owned by this object.
        // std remove_dir_all does not follow the symlink fixtures placed inside.
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
