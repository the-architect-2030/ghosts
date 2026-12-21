//! Bounded disk persistence for the i2pd-compatible torrent service: directory
//! loading of `.torrent`/`.magnet` entries, sparse `.part` data reservation and
//! resume-bitfield apply/save, completion part finalization, and metadata/
//! magnet file serialization. No networking or live scheduling is performed.
use crate::torrent::{
    MAX_BENCODE_BYTES, TorrentMeta, TorrentRegistry, TorrentState, TorrentStatus, valid_component,
    valid_tracker,
};
use ghosts_i2p_crypto::symmetric::hash::sha1;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub const MAX_DIRECTORY_ENTRIES: usize = 4096;
pub const MAX_MAGNET_FILE_SIZE: u64 = 64 * 1024;
pub const MAX_RESUME_SIZE: u64 = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TorrentStorageError {
    Io(std::io::ErrorKind),
    TooLarge,
    Limit,
    InvalidEntry,
    InvalidMetadata,
    HashMismatch,
}
impl std::fmt::Display for TorrentStorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "torrent storage: {self:?}")
    }
}
impl std::error::Error for TorrentStorageError {}
fn io_error(error: std::io::Error) -> TorrentStorageError {
    TorrentStorageError::Io(error.kind())
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TorrentDirectoryReport {
    pub torrents_loaded: usize,
    pub magnets_loaded: usize,
    pub duplicates: usize,
    pub invalid: usize,
    pub entries_skipped: usize,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TorrentInitReport {
    pub data_files: usize,
    pub existing_data_files: usize,
    pub parts_created: usize,
    pub parts_finalized: usize,
    pub resume_applied: bool,
    pub resume_ignored: bool,
    pub resume_removed: bool,
    pub completed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResumeSaveOutcome {
    SkippedEmpty,
    Removed,
    AlreadyAbsent,
    Written { bytes: usize },
}

fn hex_hash(hash: &[u8; 20]) -> String {
    let mut out = String::with_capacity(40);
    for byte in hash {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn decode_hex_hash(value: &str) -> Option<[u8; 20]> {
    if value.len() != 40 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 20];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn read_bounded(path: &Path, max: u64) -> Result<Vec<u8>, TorrentStorageError> {
    let metadata = fs::metadata(path).map_err(io_error)?;
    if !metadata.is_file() {
        return Err(TorrentStorageError::InvalidEntry);
    }
    if metadata.len() > max {
        return Err(TorrentStorageError::TooLarge);
    }
    let file = File::open(path).map_err(io_error)?;
    let mut out = Vec::with_capacity(metadata.len() as usize);
    file.take(max + 1).read_to_end(&mut out).map_err(io_error)?;
    if out.len() as u64 > max {
        return Err(TorrentStorageError::TooLarge);
    }
    Ok(out)
}

fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut value: OsString = path.as_os_str().to_os_string();
    value.push(suffix);
    PathBuf::from(value)
}

fn data_file_path(torrents_dir: &Path, meta: &TorrentMeta, index: usize) -> PathBuf {
    let file = &meta.files[index];
    if meta.single_file {
        torrents_dir.join(&meta.name)
    } else {
        let mut path = torrents_dir.join(&meta.name);
        for component in &file.path {
            path.push(component);
        }
        path
    }
}

fn resume_path(torrents_dir: &Path, name: &str) -> PathBuf {
    append_suffix(&torrents_dir.join(name), ".resume")
}

fn magnet_path(torrents_dir: &Path, info_hash: &[u8; 20]) -> PathBuf {
    torrents_dir.join(format!("{}.magnet", hex_hash(info_hash)))
}

fn torrent_path(torrents_dir: &Path, name: &str) -> PathBuf {
    append_suffix(&torrents_dir.join(name), ".torrent")
}

fn parse_magnet_file(
    input: &[u8],
) -> Result<(Option<String>, Option<String>), TorrentStorageError> {
    let text = std::str::from_utf8(input).map_err(|_| TorrentStorageError::InvalidMetadata)?;
    let mut name = None;
    let mut tracker = None;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .ok_or(TorrentStorageError::InvalidMetadata)?;
        match key.trim() {
            "dn" if name.is_none() => {
                let value = value.trim();
                if !value.is_empty() {
                    if valid_component(value.as_bytes()).is_none() {
                        return Err(TorrentStorageError::InvalidMetadata);
                    }
                    name = Some(value.to_owned());
                }
            }
            "tr" if tracker.is_none() => {
                let value = value.trim();
                if !value.is_empty() {
                    if !valid_tracker(value) {
                        return Err(TorrentStorageError::InvalidMetadata);
                    }
                    tracker = Some(value.to_owned());
                }
            }
            _ => {}
        }
    }
    Ok((name, tracker))
}

fn load_torrent_file(
    path: &Path,
    registry: &mut TorrentRegistry,
    report: &mut TorrentDirectoryReport,
) -> Result<(), TorrentStorageError> {
    let bytes = match read_bounded(path, MAX_BENCODE_BYTES as u64) {
        Ok(bytes) => bytes,
        Err(TorrentStorageError::TooLarge) | Err(TorrentStorageError::InvalidEntry) => {
            report.invalid += 1;
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    let meta = match crate::torrent::parse_metainfo(&bytes) {
        Ok(meta) => meta,
        Err(_) => {
            report.invalid += 1;
            return Ok(());
        }
    };
    match registry.add(meta) {
        Ok((_, true)) => report.torrents_loaded += 1,
        Ok((_, false)) => report.duplicates += 1,
        Err(_) => return Err(TorrentStorageError::Limit),
    }
    Ok(())
}

fn load_magnet_file(
    path: &Path,
    registry: &mut TorrentRegistry,
    report: &mut TorrentDirectoryReport,
) -> Result<(), TorrentStorageError> {
    let Some(stem) = path.file_stem().and_then(|value| value.to_str()) else {
        report.invalid += 1;
        return Ok(());
    };
    let Some(hash_text) = stem.get(..40) else {
        report.invalid += 1;
        return Ok(());
    };
    let Some(info_hash) = decode_hex_hash(hash_text) else {
        report.invalid += 1;
        return Ok(());
    };
    let bytes = match read_bounded(path, MAX_MAGNET_FILE_SIZE) {
        Ok(bytes) => bytes,
        Err(TorrentStorageError::TooLarge) | Err(TorrentStorageError::InvalidEntry) => {
            report.invalid += 1;
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    let (name, tracker) = match parse_magnet_file(&bytes) {
        Ok(parsed) => parsed,
        Err(_) => {
            report.invalid += 1;
            return Ok(());
        }
    };
    let trackers = tracker.into_iter().collect();
    match registry.add_pending(info_hash, name, trackers) {
        Ok((_, true)) => report.magnets_loaded += 1,
        Ok((_, false)) => report.duplicates += 1,
        Err(_) => return Err(TorrentStorageError::Limit),
    }
    Ok(())
}

/// Load every `.torrent` (first) and `.magnet` (second) regular file directly
/// inside `torrents_dir` in deterministic name order. Missing/non-directory
/// roots produce an empty report; invalid files are counted and skipped.
pub fn load_torrent_directory(
    torrents_dir: &Path,
    registry: &mut TorrentRegistry,
) -> Result<TorrentDirectoryReport, TorrentStorageError> {
    let metadata = match fs::metadata(torrents_dir) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(TorrentDirectoryReport::default());
        }
        Err(error) => return Err(io_error(error)),
    };
    if !metadata.is_dir() {
        return Ok(TorrentDirectoryReport::default());
    }
    let mut torrent_files = Vec::new();
    let mut magnet_files = Vec::new();
    let mut entries = 0usize;
    for entry in fs::read_dir(torrents_dir).map_err(io_error)? {
        let entry = entry.map_err(io_error)?;
        entries += 1;
        if entries > MAX_DIRECTORY_ENTRIES {
            return Err(TorrentStorageError::Limit);
        }
        let path = entry.path();
        let Some(metadata) = fs::metadata(&path).ok() else {
            continue;
        };
        if !metadata.is_file() {
            continue;
        }
        match path.extension().and_then(|value| value.to_str()) {
            Some("torrent") => torrent_files.push(path),
            Some("magnet") => magnet_files.push(path),
            _ => {}
        }
    }
    torrent_files.sort();
    magnet_files.sort();
    let mut report = TorrentDirectoryReport {
        entries_skipped: entries.saturating_sub(torrent_files.len() + magnet_files.len()),
        ..Default::default()
    };
    for path in torrent_files {
        load_torrent_file(&path, registry, &mut report)?;
    }
    for path in magnet_files {
        load_magnet_file(&path, registry, &mut report)?;
    }
    Ok(report)
}

fn create_part_file(path: &Path, length: u64) -> Result<bool, TorrentStorageError> {
    match fs::metadata(path) {
        Ok(metadata) => {
            if !metadata.is_file() {
                return Err(TorrentStorageError::InvalidEntry);
            }
            return Ok(false);
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(io_error(error)),
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(io_error)?;
    }
    let file = match OpenOptions::new().write(true).create_new(true).open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => return Ok(false),
        Err(error) => return Err(io_error(error)),
    };
    if let Err(error) = file.set_len(length) {
        let _ = fs::remove_file(path);
        return Err(io_error(error));
    }
    Ok(true)
}

fn remove_resume_if_present(path: &Path) -> Result<bool, TorrentStorageError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(io_error(error)),
    }
}

/// Initialize data storage for one loaded torrent: verify existing data files,
/// create sparse `.part` reservations for missing files, apply a matching
/// `.resume` bitfield, finalize `.part` files when complete, and remove the
/// resume file for completed torrents.
pub fn initialize_torrent_files(
    torrents_dir: &Path,
    state: &mut TorrentState,
) -> Result<TorrentInitReport, TorrentStorageError> {
    let mut report = TorrentInitReport::default();
    let mut all_existing = true;
    for (index, file) in state.meta.files.iter().enumerate() {
        if file.padding {
            continue;
        }
        report.data_files += 1;
        let full_path = data_file_path(torrents_dir, &state.meta, index);
        match fs::metadata(&full_path) {
            Ok(metadata) => {
                if !metadata.is_file() {
                    return Err(TorrentStorageError::InvalidEntry);
                }
                report.existing_data_files += 1;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                all_existing = false;
                let part_path = append_suffix(&full_path, ".part");
                if create_part_file(&part_path, file.length)? {
                    report.parts_created += 1;
                }
            }
            Err(error) => return Err(io_error(error)),
        }
    }
    let resume = resume_path(torrents_dir, &state.meta.name);
    if all_existing {
        state.complete();
        report.completed = true;
        report.resume_removed = remove_resume_if_present(&resume)?;
        return Ok(report);
    }
    if fs::metadata(&resume).is_ok() {
        match read_bounded(&resume, MAX_RESUME_SIZE) {
            Ok(bytes) if bytes.len() == state.bitfield.len() => match state.apply_resume(&bytes) {
                Ok(complete) => {
                    report.resume_applied = true;
                    if complete {
                        report.parts_finalized = finalize_torrent_parts(torrents_dir, &state.meta)?;
                        state.complete();
                        report.completed = true;
                        report.resume_removed = remove_resume_if_present(&resume)?;
                    }
                }
                Err(_) => report.resume_ignored = true,
            },
            Ok(_) => report.resume_ignored = true,
            Err(TorrentStorageError::TooLarge) | Err(TorrentStorageError::InvalidEntry) => {
                report.resume_ignored = true;
            }
            Err(error) => return Err(error),
        }
    }
    report.completed = state.is_complete();
    Ok(report)
}

fn resolve_data_file_path(
    torrents_dir: &Path,
    meta: &TorrentMeta,
    index: usize,
    complete: bool,
) -> PathBuf {
    let full_path = data_file_path(torrents_dir, meta, index);
    if complete {
        return full_path;
    }
    let part_path = append_suffix(&full_path, ".part");
    if fs::metadata(&part_path).is_ok() || fs::metadata(&full_path).is_err() {
        part_path
    } else {
        full_path
    }
}

fn finalize_torrent_parts(
    torrents_dir: &Path,
    meta: &TorrentMeta,
) -> Result<usize, TorrentStorageError> {
    let mut finalized = 0usize;
    for (index, file) in meta.files.iter().enumerate() {
        if file.padding {
            continue;
        }
        let full_path = data_file_path(torrents_dir, meta, index);
        let part_path = append_suffix(&full_path, ".part");
        if fs::metadata(&part_path).is_ok() {
            fs::rename(&part_path, &full_path).map_err(io_error)?;
            finalized += 1;
        }
    }
    Ok(finalized)
}

/// Write a full verified piece across the torrent's data files, update the
/// in-memory bitfield, finalize `.part` files when the torrent becomes
/// complete, and remove any completed resume file.
pub fn write_torrent_piece(
    torrents_dir: &Path,
    state: &mut TorrentState,
    index: usize,
    data: &[u8],
) -> Result<bool, TorrentStorageError> {
    let expected_size = state
        .meta
        .piece_size(index)
        .ok_or(TorrentStorageError::InvalidEntry)?;
    if data.len() != expected_size {
        return Err(TorrentStorageError::InvalidEntry);
    }
    if state.has_piece(index) {
        return Ok(false);
    }
    if sha1(data)[..] != state.meta.pieces[index][..] {
        return Err(TorrentStorageError::HashMismatch);
    }
    let complete_before = state.is_complete();
    let piece_start = (index as u64)
        .checked_mul(u64::from(state.meta.piece_length))
        .ok_or(TorrentStorageError::InvalidEntry)?;
    let piece_end = piece_start
        .checked_add(data.len() as u64)
        .ok_or(TorrentStorageError::InvalidEntry)?;
    for (file_index, file) in state.meta.files.iter().enumerate() {
        let file_start = file.offset;
        let file_end = file
            .offset
            .checked_add(file.length)
            .ok_or(TorrentStorageError::InvalidEntry)?;
        let overlap_start = piece_start.max(file_start);
        let overlap_end = piece_end.min(file_end);
        if overlap_end <= overlap_start {
            continue;
        }
        if file.padding {
            continue;
        }
        let data_offset = (overlap_start - piece_start) as usize;
        let length = (overlap_end - overlap_start) as usize;
        let file_offset = overlap_start - file_start;
        let path = resolve_data_file_path(torrents_dir, &state.meta, file_index, complete_before);
        let mut handle = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(io_error)?;
        handle
            .seek(SeekFrom::Start(file_offset))
            .map_err(io_error)?;
        handle
            .write_all(&data[data_offset..data_offset + length])
            .map_err(io_error)?;
        handle.flush().map_err(io_error)?;
    }
    let added = state
        .apply_piece(index, data)
        .map_err(|_| TorrentStorageError::InvalidEntry)?;
    if added && state.is_complete() {
        finalize_torrent_parts(torrents_dir, &state.meta)?;
        let resume = resume_path(torrents_dir, &state.meta.name);
        remove_resume_if_present(&resume)?;
    }
    Ok(added)
}

/// Read a full piece from the torrent's data files. Padding regions are
/// returned as zero bytes.
pub fn read_torrent_piece(
    torrents_dir: &Path,
    state: &TorrentState,
    index: usize,
) -> Result<Vec<u8>, TorrentStorageError> {
    let size = state
        .meta
        .piece_size(index)
        .ok_or(TorrentStorageError::InvalidEntry)?;
    let piece_start = (index as u64)
        .checked_mul(u64::from(state.meta.piece_length))
        .ok_or(TorrentStorageError::InvalidEntry)?;
    let piece_end = piece_start
        .checked_add(size as u64)
        .ok_or(TorrentStorageError::InvalidEntry)?;
    let mut data = vec![0u8; size];
    let complete = state.is_complete();
    for (file_index, file) in state.meta.files.iter().enumerate() {
        let file_start = file.offset;
        let file_end = file
            .offset
            .checked_add(file.length)
            .ok_or(TorrentStorageError::InvalidEntry)?;
        let overlap_start = piece_start.max(file_start);
        let overlap_end = piece_end.min(file_end);
        if overlap_end <= overlap_start {
            continue;
        }
        if file.padding {
            continue;
        }
        let data_offset = (overlap_start - piece_start) as usize;
        let length = (overlap_end - overlap_start) as usize;
        let file_offset = overlap_start - file_start;
        let path = resolve_data_file_path(torrents_dir, &state.meta, file_index, complete);
        let mut handle = File::open(&path).map_err(io_error)?;
        handle
            .seek(SeekFrom::Start(file_offset))
            .map_err(io_error)?;
        handle
            .read_exact(&mut data[data_offset..data_offset + length])
            .map_err(io_error)?;
    }
    Ok(data)
}

/// Re-hash every piece from disk, rebuilding the in-memory bitfield and
/// completing/finalizing the torrent when all pieces verify.
pub fn verify_torrent_files(
    torrents_dir: &Path,
    state: &mut TorrentState,
) -> Result<usize, TorrentStorageError> {
    state.bitfield.fill(0);
    state.downloaded = 0;
    state.status = TorrentStatus::Downloading;
    let count = state.meta.pieces.len();
    let mut verified = 0usize;
    for index in 0..count {
        let data = read_torrent_piece(torrents_dir, state, index)?;
        if sha1(&data)[..] == state.meta.pieces[index][..]
            && state
                .apply_piece(index, &data)
                .map_err(|_| TorrentStorageError::InvalidEntry)?
        {
            verified += 1;
        }
    }
    if state.is_complete() {
        finalize_torrent_parts(torrents_dir, &state.meta)?;
        let resume = resume_path(torrents_dir, &state.meta.name);
        remove_resume_if_present(&resume)?;
    }
    Ok(verified)
}

/// Persist the current resume bitfield following i2pd semantics: empty
/// bitfields are skipped, complete torrents remove any resume file, and partial
/// bitfields are atomically written to `<torrents_dir>/<name>.resume`.
pub fn save_torrent_resume(
    torrents_dir: &Path,
    state: &TorrentState,
) -> Result<ResumeSaveOutcome, TorrentStorageError> {
    let bitfield = state.resume_bytes();
    if !bitfield.iter().any(|byte| *byte != 0) {
        return Ok(ResumeSaveOutcome::SkippedEmpty);
    }
    let resume = resume_path(torrents_dir, &state.meta.name);
    if state.is_complete() {
        return match fs::remove_file(&resume) {
            Ok(()) => Ok(ResumeSaveOutcome::Removed),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                Ok(ResumeSaveOutcome::AlreadyAbsent)
            }
            Err(error) => Err(io_error(error)),
        };
    }
    let temp = append_suffix(&resume, ".tmp");
    let write_result = (|| -> Result<(), TorrentStorageError> {
        let mut file = File::create(&temp).map_err(io_error)?;
        file.write_all(bitfield).map_err(io_error)?;
        file.flush().map_err(io_error)?;
        Ok(())
    })();
    if let Err(error) = write_result {
        let _ = fs::remove_file(&temp);
        return Err(error);
    }
    if let Err(error) = fs::rename(&temp, &resume) {
        let _ = fs::remove_file(&temp);
        return Err(io_error(error));
    }
    Ok(ResumeSaveOutcome::Written {
        bytes: bitfield.len(),
    })
}

/// Save a `<name>.torrent` document (minimal `announce` + exact signed `info`
/// bytes) under the torrents directory.
pub fn save_torrent_metadata(
    torrents_dir: &Path,
    meta: &TorrentMeta,
) -> Result<PathBuf, TorrentStorageError> {
    let content = meta
        .torrent_file_content()
        .map_err(|_| TorrentStorageError::InvalidMetadata)?;
    let path = torrent_path(torrents_dir, &meta.name);
    fs::write(&path, content).map_err(io_error)?;
    Ok(path)
}

/// Save `<hex-info-hash>.magnet` with top-level `dn`/`tr` keys matching i2pd's
/// property-tree magnet file.
pub fn save_magnet_file(
    torrents_dir: &Path,
    info_hash: &[u8; 20],
    name: &str,
    announce: Option<&str>,
) -> Result<PathBuf, TorrentStorageError> {
    if !name.is_empty() && valid_component(name.as_bytes()).is_none() {
        return Err(TorrentStorageError::InvalidMetadata);
    }
    let announce = announce.unwrap_or("");
    if !announce.is_empty() && !valid_tracker(announce) {
        return Err(TorrentStorageError::InvalidMetadata);
    }
    let path = magnet_path(torrents_dir, info_hash);
    fs::write(&path, format!("dn={name}\ntr={announce}\n")).map_err(io_error)?;
    Ok(path)
}

/// Convenience helper to write torrent metadata in memory (used by tests and
/// callers that persist a document separately from disk metadata files).
pub fn encode_torrent_metadata(meta: &TorrentMeta) -> Result<Vec<u8>, TorrentStorageError> {
    meta.torrent_file_content()
        .map_err(|_| TorrentStorageError::InvalidMetadata)
}
