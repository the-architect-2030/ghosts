use ghosts_client::torrent::{
    Bencode, TorrentRegistry, TorrentState, TorrentStatus, bencode_encode, parse_metainfo,
};
use ghosts_client::torrent_storage::*;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn dict(items: Vec<(&[u8], Bencode)>) -> Bencode {
    Bencode::Dict(
        items
            .into_iter()
            .map(|(k, v)| (k.to_vec(), v))
            .collect::<BTreeMap<_, _>>(),
    )
}
fn bytes(s: &[u8]) -> Bencode {
    Bencode::Bytes(s.to_vec())
}
fn make_single(data: &[u8], name: &[u8]) -> Vec<u8> {
    let piece_len = 16 * 1024usize;
    let pieces = data
        .chunks(piece_len)
        .flat_map(ghosts_crypto::symmetric::hash::sha1)
        .collect::<Vec<_>>();
    let info = dict(vec![
        (b"name", bytes(name)),
        (b"piece length", Bencode::Int(piece_len as i64)),
        (b"pieces", bytes(&pieces)),
        (b"length", Bencode::Int(data.len() as i64)),
    ]);
    bencode_encode(&dict(vec![
        (b"announce", bytes(b"http://tracker.i2p:7070/announce")),
        (b"info", info),
    ]))
    .unwrap()
}
fn make_multi(data: &[u8], name: &[u8]) -> Vec<u8> {
    let piece_len = 16 * 1024usize;
    let pieces = data
        .chunks(piece_len)
        .flat_map(ghosts_crypto::symmetric::hash::sha1)
        .collect::<Vec<_>>();
    let files = Bencode::List(vec![
        dict(vec![
            (b"length", Bencode::Int(30_000)),
            (b"path", Bencode::List(vec![bytes(b"dir"), bytes(b"a.bin")])),
        ]),
        dict(vec![
            (b"length", Bencode::Int(20_000)),
            (b"path", Bencode::List(vec![bytes(b"dir"), bytes(b"b.bin")])),
        ]),
    ]);
    let info = dict(vec![
        (b"name", bytes(name)),
        (b"piece length", Bencode::Int(piece_len as i64)),
        (b"pieces", bytes(&pieces)),
        (b"files", files),
    ]);
    bencode_encode(&dict(vec![(b"info", info)])).unwrap()
}
fn temp_dir(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "ghosts-torrent-storage-{}-{name}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    path
}
fn append(path: &Path, suffix: &str) -> PathBuf {
    let mut value = path.as_os_str().to_os_string();
    value.push(suffix);
    PathBuf::from(value)
}

#[test]
fn directory_loads_torrents_and_magnets_and_skips_invalid() -> TestResult {
    let dir = temp_dir("directory");
    let data = vec![0x11u8; 40_000];
    let torrent = make_single(&data, b"file.bin");
    fs::write(dir.join("a.torrent"), &torrent)?;
    fs::write(dir.join("b.torrent"), &torrent)?;
    fs::write(dir.join("bad.torrent"), b"not bencode")?;
    fs::write(dir.join("notes.txt"), b"ignored")?;
    let hash_hex = "0102030405060708090a0b0c0d0e0f1011121314";
    fs::write(
        dir.join(format!("{hash_hex}.magnet")),
        b"; comment\ndn=My File\ntr=http://tracker.i2p/announce\n",
    )?;
    let bad_hash_hex = "1112131415161718191a1b1c1d1e1f2021222324";
    fs::write(dir.join(format!("{bad_hash_hex}.magnet")), b"dn=..\n")?;
    fs::write(dir.join("short.magnet"), b"dn=Name\ntr=http://x.i2p/a\n")?;
    fs::create_dir(dir.join("nested"))?;
    fs::write(dir.join("nested").join("ignored.torrent"), &torrent)?;

    let mut registry = TorrentRegistry::new();
    let report = load_torrent_directory(&dir, &mut registry)?;
    assert_eq!(report.torrents_loaded, 1);
    assert_eq!(report.magnets_loaded, 1);
    assert_eq!(report.duplicates, 1);
    assert_eq!(report.invalid, 3);
    assert_eq!(report.entries_skipped, 2);
    assert_eq!(registry.count(), 2);
    let state = registry.get(1).expect("loaded torrent");
    assert_eq!(state.meta.name, "file.bin");
    let pending = registry.get_pending(2).expect("loaded magnet");
    assert_eq!(pending.name.as_deref(), Some("My File"));
    assert_eq!(pending.trackers, ["http://tracker.i2p/announce"]);

    let missing = dir.join("does-not-exist");
    let empty = load_torrent_directory(&missing, &mut registry)?;
    assert_eq!(empty, TorrentDirectoryReport::default());
    let file_root = dir.join("notes.txt");
    let empty = load_torrent_directory(&file_root, &mut registry)?;
    assert_eq!(empty, TorrentDirectoryReport::default());

    // Oversized magnet file is counted invalid rather than loaded.
    let huge_dir = temp_dir("huge-magnet");
    let huge = huge_dir.join(format!("{hash_hex}.magnet"));
    fs::File::create(&huge)?.set_len(MAX_MAGNET_FILE_SIZE + 1)?;
    let mut registry = TorrentRegistry::new();
    let report = load_torrent_directory(&huge_dir, &mut registry)?;
    assert_eq!(report.invalid, 1);
    assert_eq!(registry.count(), 0);
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&huge_dir);
    Ok(())
}

#[test]
fn init_reserves_parts_applies_resume_and_finalizes_complete() -> TestResult {
    let dir = temp_dir("init");
    let data = vec![0x22u8; 50_000];
    let meta = parse_metainfo(&make_multi(&data, b"bundle"))?;
    let mut state = TorrentState::new(meta.clone());
    let report = initialize_torrent_files(&dir, &mut state)?;
    assert_eq!(report.data_files, 2);
    assert_eq!(report.existing_data_files, 0);
    assert_eq!(report.parts_created, 2);
    assert!(!report.completed);
    let root = dir.join("bundle");
    let part_a = append(&root.join("dir").join("a.bin"), ".part");
    let part_b = append(&root.join("dir").join("b.bin"), ".part");
    assert_eq!(fs::metadata(&part_a)?.len(), 30_000);
    assert_eq!(fs::metadata(&part_b)?.len(), 20_000);
    assert!(!root.join("dir").join("a.bin").exists());

    // Empty resume is skipped.
    assert_eq!(
        save_torrent_resume(&dir, &state)?,
        ResumeSaveOutcome::SkippedEmpty
    );
    assert!(!append(&root, ".resume").exists());

    // Partial resume writes raw bitfield bytes; reload applies it.
    assert!(state.apply_piece(0, &data[..16 * 1024])?);
    assert_eq!(
        save_torrent_resume(&dir, &state)?,
        ResumeSaveOutcome::Written { bytes: 1 }
    );
    let resume_path = append(&root, ".resume");
    assert_eq!(fs::read(&resume_path)?, [0x80]);
    let mut restored = TorrentState::new(meta.clone());
    let report = initialize_torrent_files(&dir, &mut restored)?;
    assert!(report.resume_applied);
    assert!(!report.resume_ignored);
    assert!(!report.completed);
    assert_eq!(report.parts_created, 0);
    assert!(restored.has_piece(0));
    assert_eq!(restored.downloaded, 16 * 1024);
    assert_eq!(restored.status, TorrentStatus::Downloading);

    // Complete resume finalizes parts, marks seeding and removes resume.
    fs::write(&resume_path, [0xf0])?;
    let mut complete_state = TorrentState::new(meta.clone());
    let report = initialize_torrent_files(&dir, &mut complete_state)?;
    assert!(report.resume_applied);
    assert!(report.completed);
    assert_eq!(report.parts_finalized, 2);
    assert!(report.resume_removed);
    assert_eq!(complete_state.status, TorrentStatus::Seeding);
    assert!(complete_state.is_complete());
    assert!(!part_a.exists() && !part_b.exists());
    assert_eq!(fs::metadata(root.join("dir").join("a.bin"))?.len(), 30_000);
    assert_eq!(fs::metadata(root.join("dir").join("b.bin"))?.len(), 20_000);
    assert!(!resume_path.exists());
    assert_eq!(
        save_torrent_resume(&dir, &complete_state)?,
        ResumeSaveOutcome::AlreadyAbsent
    );

    // Existing complete data completes directly and removes a stale resume.
    let single_dir = temp_dir("existing");
    let single_meta = parse_metainfo(&make_single(&data, b"single.bin"))?;
    fs::write(single_dir.join("single.bin"), &data)?;
    fs::write(append(&single_dir.join("single.bin"), ".resume"), [0x80])?;
    let mut single_state = TorrentState::new(single_meta);
    let report = initialize_torrent_files(&single_dir, &mut single_state)?;
    assert_eq!(report.existing_data_files, 1);
    assert_eq!(report.parts_created, 0);
    assert!(report.completed);
    assert!(report.resume_removed);
    assert_eq!(single_state.status, TorrentStatus::Seeding);
    assert!(!append(&single_dir.join("single.bin"), ".resume").exists());

    // Malformed/mismatched/oversized resumes are ignored safely.
    let bad_dir = temp_dir("bad-resume");
    let meta = parse_metainfo(&make_multi(&data, b"bundle"))?;
    let mut bad_state = TorrentState::new(meta.clone());
    initialize_torrent_files(&bad_dir, &mut bad_state)?;
    let bad_resume = append(&bad_dir.join("bundle"), ".resume");
    fs::write(&bad_resume, [0xff, 0xff])?;
    let mut ignored = TorrentState::new(meta.clone());
    let report = initialize_torrent_files(&bad_dir, &mut ignored)?;
    assert!(report.resume_ignored);
    assert!(!report.resume_applied);
    assert!(!ignored.is_complete());
    fs::File::create(&bad_resume)?.set_len(MAX_RESUME_SIZE + 1)?;
    let mut ignored = TorrentState::new(meta);
    let report = initialize_torrent_files(&bad_dir, &mut ignored)?;
    assert!(report.resume_ignored);
    assert!(!report.completed);

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&single_dir);
    let _ = fs::remove_dir_all(&bad_dir);
    Ok(())
}

#[test]
fn metadata_magnet_save_roundtrip_and_validation() -> TestResult {
    let dir = temp_dir("save");
    let data = vec![0x33u8; 20_000];
    let meta = parse_metainfo(&make_single(&data, b"file.bin"))?;
    let path = save_torrent_metadata(&dir, &meta)?;
    assert_eq!(path, dir.join("file.bin.torrent"));
    let reparsed = parse_metainfo(&fs::read(&path)?)?;
    assert_eq!(reparsed.info_hash, meta.info_hash);
    assert_eq!(encode_torrent_metadata(&meta)?, fs::read(&path)?);

    let magnet_hash = [0xabu8; 20];
    let magnet_path = save_magnet_file(
        &dir,
        &magnet_hash,
        "Magnet File",
        Some("udp://tracker.i2p:6969/announce"),
    )?;
    assert_eq!(magnet_path, dir.join(format!("{}.magnet", "ab".repeat(20))));
    assert_eq!(
        fs::read_to_string(&magnet_path)?,
        "dn=Magnet File\ntr=udp://tracker.i2p:6969/announce\n"
    );
    assert_eq!(
        save_magnet_file(&dir, &magnet_hash, "../bad", None).unwrap_err(),
        TorrentStorageError::InvalidMetadata
    );
    assert_eq!(
        save_magnet_file(&dir, &magnet_hash, "ok", Some("ftp://bad")).unwrap_err(),
        TorrentStorageError::InvalidMetadata
    );

    let mut registry = TorrentRegistry::new();
    let report = load_torrent_directory(&dir, &mut registry)?;
    assert_eq!(report.torrents_loaded, 1);
    assert_eq!(report.magnets_loaded, 1);
    assert_eq!(registry.count(), 2);

    // Completed torrent removes an existing resume file.
    let mut state = TorrentState::new(meta);
    state.complete();
    let resume = append(&dir.join("file.bin"), ".resume");
    fs::write(&resume, [0xf0])?;
    assert_eq!(
        save_torrent_resume(&dir, &state)?,
        ResumeSaveOutcome::Removed
    );
    assert!(!resume.exists());
    assert_eq!(
        save_torrent_resume(&dir, &state)?,
        ResumeSaveOutcome::AlreadyAbsent
    );
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
