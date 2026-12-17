use super::{
    HEADER_LEN, MAX_PAYLOAD, RecordKey, StorageError, decode_record, encode_record,
    encoded_record_len,
};
use std::fmt;
use std::fs::{self, DirBuilder, File, Metadata, OpenOptions, TryLockError};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use zeroize::Zeroizing;

// Linux x86_64 UAPI flags, not foreign implementations. The backend is explicitly
// target-gated: some other Linux architectures use different flag values.
const O_NOFOLLOW: i32 = 0x20000;
const O_DIRECTORY: i32 = 0x10000;
const O_NONBLOCK: i32 = 0x800;
const MARKER: &[u8] = b"GHOSTS-DATA\0\x01";
const LOCK: &str = ".ghosts-lock";
const FORMAT: &str = ".ghosts-format";
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn secure_ancestors(path: &Path, owner: u32) -> Result<(), StorageError> {
    if !path.is_absolute()
        || path
            .components()
            .any(|part| matches!(part, Component::ParentDir | Component::CurDir))
    {
        return Err(StorageError::InvalidPath);
    }
    for ancestor in path.ancestors() {
        let metadata = fs::symlink_metadata(ancestor)?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err(StorageError::UnsafeFile);
        }
        // Sticky directories such as /tmp cannot have other users' entries
        // renamed by an unprivileged attacker. Same-UID/root attackers excluded.
        if metadata.mode() & 0o022 != 0
            && (metadata.mode() & 0o1000 == 0 || (metadata.uid() != 0 && metadata.uid() != owner))
        {
            return Err(StorageError::InsecurePermissions);
        }
    }
    Ok(())
}

fn regular(metadata: &Metadata, owner: u32) -> Result<(), StorageError> {
    if !metadata.is_file() || metadata.nlink() != 1 || metadata.uid() != owner {
        return Err(StorageError::UnsafeFile);
    }
    if metadata.mode() & 0o777 != 0o600 {
        return Err(StorageError::InsecurePermissions);
    }
    Ok(())
}

fn open_read(path: &Path, owner: u32) -> Result<File, StorageError> {
    regular(&fs::symlink_metadata(path)?, owner)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(path)?;
    regular(&file.metadata()?, owner)?;
    Ok(file)
}
fn create_file(path: &Path, owner: u32) -> Result<File, StorageError> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW)
        .open(path)?;
    if let Err(error) = file
        .metadata()
        .map_err(StorageError::from)
        .and_then(|metadata| regular(&metadata, owner))
    {
        let _ = fs::remove_file(path);
        return Err(error);
    }
    Ok(file)
}

fn read_bounded(mut file: File, limit: usize) -> Result<Zeroizing<Vec<u8>>, StorageError> {
    let length = usize::try_from(file.metadata()?.len()).map_err(|_| StorageError::Limit)?;
    if length > limit {
        return Err(StorageError::Limit);
    }
    let mut bytes = Zeroizing::new(Vec::new());
    bytes
        .try_reserve_exact(length)
        .map_err(|_| StorageError::Limit)?;
    bytes.resize(length, 0);
    file.read_exact(&mut bytes).map_err(|error| {
        if error.kind() == std::io::ErrorKind::UnexpectedEof {
            StorageError::Corrupt
        } else {
            error.into()
        }
    })?;
    let mut trailing = [0; 1];
    if file.read(&mut trailing)? != 0 {
        return Err(StorageError::Corrupt);
    }
    Ok(bytes)
}

/// Linux x86_64 private, locked flat record store. Requires a trusted parent and excludes
/// hostile same-UID/root directory mutation. See M05.md before operational use.
/// The persistent lock file is never unlinked on drop (which would break locking).
pub struct DataDir {
    root: PathBuf,
    directory: File,
    _lock: StoreLock,
    owner: u32,
}
impl fmt::Debug for DataDir {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DataDir { path: <redacted> }")
    }
}

impl DataDir {
    /// Creates only a new dedicated directory, never adopting or chmod'ing an
    /// existing folder. Partial initialization is left for explicit inspection.
    pub fn create(parent: &Path, name: &str) -> Result<Self, StorageError> {
        let name = RecordKey::new(name)?;
        let parent_metadata = fs::symlink_metadata(parent)?;
        secure_ancestors(parent, parent_metadata.uid())?;
        // A directly writable parent, even sticky, is not accepted for creation.
        if parent_metadata.mode() & 0o022 != 0 {
            return Err(StorageError::InsecurePermissions);
        }
        let root = parent.join(name.as_str());
        DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .map_err(|error| {
                if error.kind() == std::io::ErrorKind::AlreadyExists {
                    StorageError::AlreadyExists
                } else {
                    error.into()
                }
            })?;
        let metadata = fs::symlink_metadata(&root)?;
        if metadata.mode() & 0o777 != 0o700 {
            return Err(StorageError::InsecurePermissions);
        }
        let owner = metadata.uid();
        if parent_metadata.uid() != 0 && parent_metadata.uid() != owner {
            return Err(StorageError::InsecurePermissions);
        }
        secure_ancestors(&root, owner)?;
        let lock = create_file(&root.join(LOCK), owner)?;
        let lock = StoreLock::acquire(lock)?;
        let mut marker = create_file(&root.join(FORMAT), owner)?;
        marker.write_all(MARKER)?;
        marker.sync_all()?;
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW | O_DIRECTORY)
            .open(&root)?;
        directory.sync_all()?;
        File::open(parent)?.sync_all()?;
        Ok(Self {
            root,
            directory,
            _lock: lock,
            owner,
        })
    }

    /// Opens only a valid ghosts-marked directory with private permissions and
    /// its existing lock. No files are created/repaired, and foreign stores fail.
    pub fn open(root: &Path) -> Result<Self, StorageError> {
        let metadata = fs::symlink_metadata(root)?;
        if metadata.mode() & 0o777 != 0o700 {
            return Err(StorageError::InsecurePermissions);
        }
        let owner = metadata.uid();
        secure_ancestors(root, owner)?;
        let marker = open_read(&root.join(FORMAT), owner).map_err(|error| match error {
            StorageError::Io(std::io::ErrorKind::NotFound) => StorageError::NotGhostsDirectory,
            _ => error,
        })?;
        if read_bounded(marker, MARKER.len())?.as_slice() != MARKER {
            return Err(StorageError::NotGhostsDirectory);
        }
        regular(&fs::symlink_metadata(root.join(LOCK))?, owner)?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(O_NOFOLLOW | O_NONBLOCK)
            .open(root.join(LOCK))?;
        regular(&lock.metadata()?, owner)?;
        if lock.metadata()?.len() != 0 {
            return Err(StorageError::Corrupt);
        }
        let lock = StoreLock::acquire(lock)?;
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW | O_DIRECTORY)
            .open(root)?;
        Ok(Self {
            root: root.to_owned(),
            directory,
            _lock: lock,
            owner,
        })
    }

    /// Explicit path access for the operator/configuration loader, never Debug.
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn ensure_root(&self) -> Result<(), StorageError> {
        secure_ancestors(&self.root, self.owner)?;
        let named = fs::symlink_metadata(&self.root)?;
        let held = self.directory.metadata()?;
        if named.ino() != held.ino() || named.dev() != held.dev() {
            return Err(StorageError::UnsafeFile);
        }
        if named.mode() & 0o777 != 0o700 {
            return Err(StorageError::InsecurePermissions);
        }
        Ok(())
    }

    /// Reads a complete expected-kind record, bounded before allocation. Missing,
    /// corrupt, oversized, insecure or linked files are explicit errors.
    pub fn read_record(
        &self,
        key: &RecordKey,
        kind: u16,
        limit: usize,
    ) -> Result<Vec<u8>, StorageError> {
        self.ensure_root()?;
        let file = open_read(&self.root.join(key.as_str()), self.owner)?;
        let mut bytes = read_bounded(file, HEADER_LEN + limit.min(MAX_PAYLOAD))?;
        decode_record(&bytes, kind, limit)?;
        bytes.drain(..HEADER_LEN);
        Ok(std::mem::take(&mut *bytes))
    }

    /// Lists flat record keys in stable order, never following directories/links.
    /// All directory entries (including control/orphan files) consume scan budget,
    /// clamped to 4096. Unknown/insecure files fail explicitly; no recursive scan.
    pub fn list_records(&self, max_entries: usize) -> Result<Vec<RecordKey>, StorageError> {
        self.ensure_root()?;
        let mut records = Vec::new();
        for (index, entry) in fs::read_dir(&self.root)?.enumerate() {
            if index >= max_entries.min(4096) {
                return Err(StorageError::Limit);
            }
            let entry = entry?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| StorageError::InvalidPath)?;
            if name == LOCK || name == FORMAT || name.starts_with(".ghosts-tmp-") {
                continue;
            }
            let key = RecordKey::new(&name)?;
            regular(&fs::symlink_metadata(entry.path())?, self.owner)?;
            records.push(key);
        }
        records.sort_by(|left, right| left.as_str().cmp(right.as_str()));
        Ok(records)
    }

    /// Removes only a validated expected-kind record. No recursion or wildcard
    /// deletion; absent records return false. Corrupt/insecure files are retained
    /// for explicit repair. A post-unlink sync failure is DurabilityUnknown.
    pub fn remove_record(
        &mut self,
        key: &RecordKey,
        kind: u16,
        limit: usize,
    ) -> Result<bool, StorageError> {
        match self.read_record(key, kind, limit) {
            Ok(_) => {}
            Err(StorageError::Io(std::io::ErrorKind::NotFound)) => return Ok(false),
            Err(error) => return Err(error),
        }
        fs::remove_file(self.root.join(key.as_str()))?;
        self.directory
            .sync_all()
            .map_err(|_| StorageError::DurabilityUnknown)?;
        Ok(true)
    }

    /// Atomically replaces one record. Before rename, errors preserve old bytes.
    /// DurabilityUnknown after rename is distinct. Caller limits cap work/memory.
    pub fn write_record(
        &mut self,
        key: &RecordKey,
        kind: u16,
        payload: &[u8],
        limit: usize,
    ) -> Result<(), StorageError> {
        self.write_with(key, kind, payload, limit, |_| Ok(()))
    }

    fn write_with(
        &mut self,
        key: &RecordKey,
        kind: u16,
        payload: &[u8],
        limit: usize,
        mut hook: impl FnMut(Stage) -> Result<(), StorageError>,
    ) -> Result<(), StorageError> {
        self.ensure_root()?;
        let size = encoded_record_len(payload.len(), limit)?;
        let mut bytes = Zeroizing::new(Vec::new());
        bytes
            .try_reserve_exact(size)
            .map_err(|_| StorageError::Limit)?;
        bytes.resize(size, 0);
        encode_record(kind, payload, &mut bytes, limit)?;
        let target = self.root.join(key.as_str());
        match fs::symlink_metadata(&target) {
            Ok(metadata) => regular(&metadata, self.owner)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let mut created = None;
        for _ in 0..32 {
            let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let path = self
                .root
                .join(format!(".ghosts-tmp-{}-{sequence}", std::process::id()));
            match create_file(&path, self.owner) {
                Ok(file) => {
                    created = Some((TempFile(path), file));
                    break;
                }
                Err(StorageError::Io(std::io::ErrorKind::AlreadyExists)) => continue,
                Err(error) => return Err(error),
            }
        }
        let (temporary, mut file) = created.ok_or(StorageError::Limit)?;
        hook(Stage::Created)?;
        file.write_all(&bytes)?;
        hook(Stage::Written)?;
        file.sync_all()?;
        hook(Stage::BeforeRename)?;
        fs::rename(&temporary.0, &target)?;
        // TempFile cleanup now only attempts the vanished temporary name.
        if hook(Stage::AfterRename).is_err() || self.directory.sync_all().is_err() {
            return Err(StorageError::DurabilityUnknown);
        }
        Ok(())
    }

    /// Copies only an explicitly supplied private ghosts-format record. Does not
    /// import C++ private-key formats (M16), move/delete source data or discover
    /// user directories. Source and target may not be the same underlying file.
    pub fn copy_record_from(
        &mut self,
        source: &Path,
        target: &RecordKey,
        kind: u16,
        limit: usize,
    ) -> Result<(), StorageError> {
        let parent = source.parent().ok_or(StorageError::InvalidPath)?;
        secure_ancestors(parent, self.owner)?;
        let file = open_read(source, self.owner)?;
        if let Ok(target_metadata) = fs::symlink_metadata(self.root.join(target.as_str())) {
            let source_metadata = file.metadata()?;
            if target_metadata.ino() == source_metadata.ino()
                && target_metadata.dev() == source_metadata.dev()
            {
                return Err(StorageError::InvalidPath);
            }
        }
        let bytes = read_bounded(file, HEADER_LEN + limit.min(MAX_PAYLOAD))?;
        let record = decode_record(&bytes, kind, limit)?;
        self.write_record(target, kind, record.payload(), limit)
    }
}

struct StoreLock(File);
impl StoreLock {
    fn acquire(file: File) -> Result<Self, StorageError> {
        file.try_lock().map_err(|error| match error {
            TryLockError::WouldBlock => StorageError::Locked,
            TryLockError::Error(error) => error.into(),
        })?;
        Ok(Self(file))
    }
}
impl Drop for StoreLock {
    fn drop(&mut self) {
        // Unlock explicitly before closing: another thread spawning a child may
        // transiently inherit this fd between fork and CLOEXEC. Merely closing
        // our copy can otherwise retain the flock until the child execs.
        let _ = self.0.unlock();
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Created,
    Written,
    BeforeRename,
    AfterRename,
}
struct TempFile(PathBuf);
impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn injected_write_failures_preserve_old_record_and_cleanup_only_own_temp() {
        let fixture = PathBuf::from(format!(
            "/tmp/opencode/ghosts-fault-{}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        DirBuilder::new().mode(0o700).create(&fixture).unwrap();
        let mut store = DataDir::create(&fixture, "store").unwrap();
        let key = RecordKey::new("keys").unwrap();
        store.write_record(&key, 1, b"old", 128).unwrap();
        let orphan = store.root.join(".ghosts-tmp-orphan");
        fs::write(&orphan, b"previous crash").unwrap();
        for (stage, kind) in [
            (Stage::Created, std::io::ErrorKind::StorageFull),
            (Stage::Written, std::io::ErrorKind::WriteZero),
            (Stage::BeforeRename, std::io::ErrorKind::Interrupted),
        ] {
            let result = store.write_with(&key, 1, b"new", 128, |seen| {
                if seen == stage {
                    Err(StorageError::Io(kind))
                } else {
                    Ok(())
                }
            });
            assert!(result.is_err());
            assert_eq!(store.read_record(&key, 1, 128).unwrap(), b"old");
            assert_eq!(fs::read(&orphan).unwrap(), b"previous crash");
            assert_eq!(fs::read_dir(store.root()).unwrap().count(), 4);
        }
        assert_eq!(
            store.write_with(&key, 1, b"new", 128, |seen| if seen == Stage::AfterRename {
                Err(StorageError::Io(std::io::ErrorKind::Other))
            } else {
                Ok(())
            }),
            Err(StorageError::DurabilityUnknown)
        );
        assert_eq!(store.read_record(&key, 1, 128).unwrap(), b"new");
        let root = store.root.clone();
        drop(store);
        let reopened = DataDir::open(&root).unwrap();
        assert_eq!(reopened.read_record(&key, 1, 128).unwrap(), b"new");
        drop(reopened);
        // Exact files created by this test only; no recursive deletion.
        for name in ["keys", LOCK, FORMAT, ".ghosts-tmp-orphan"] {
            fs::remove_file(root.join(name)).unwrap();
        }
        fs::remove_dir(root).unwrap();
        fs::remove_dir(fixture).unwrap();
    }
}
