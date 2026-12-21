use ghosts_i2p_client::torrent::*;
use std::collections::BTreeMap;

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
fn make_meta(single: bool, name: &[u8], data: &[u8], piece_len: u32) -> Vec<u8> {
    let mut pieces = Vec::new();
    for chunk in data.chunks(piece_len as usize) {
        pieces.extend_from_slice(&ghosts_i2p_crypto::symmetric::hash::sha1(chunk));
    }
    let info = if single {
        dict(vec![
            (b"name", bytes(name)),
            (b"piece length", Bencode::Int(i64::from(piece_len))),
            (b"pieces", bytes(&pieces)),
            (b"length", Bencode::Int(data.len() as i64)),
        ])
    } else {
        let half = data.len() / 2;
        let files = Bencode::List(vec![
            dict(vec![
                (b"length", Bencode::Int(half as i64)),
                (b"path", Bencode::List(vec![bytes(b"dir"), bytes(b"a.bin")])),
            ]),
            dict(vec![
                (b"length", Bencode::Int((data.len() - half) as i64)),
                (
                    b"path",
                    Bencode::List(vec![bytes(b"dir"), bytes(b".pad"), bytes(b"1")]),
                ),
            ]),
        ]);
        dict(vec![
            (b"name", bytes(name)),
            (b"piece length", Bencode::Int(i64::from(piece_len))),
            (b"pieces", bytes(&pieces)),
            (b"files", files),
        ])
    };
    bencode_encode(&dict(vec![
        (b"announce", bytes(b"http://tracker.i2p:7070/announce")),
        (b"info", info),
    ]))
    .unwrap()
}

#[test]
fn bencode_roundtrip_and_strict_bounds() {
    let value = dict(vec![
        (b"a", Bencode::Int(-7)),
        (b"b", Bencode::List(vec![bytes(b"x"), Bencode::Int(0)])),
    ]);
    let encoded = bencode_encode(&value).unwrap();
    assert_eq!(bencode_parse(&encoded).unwrap(), value);
    for bad in [
        &b"i01e"[..],
        b"i-0e",
        b"i1",
        b"d1:ai1e1:ai2ee",
        b"d1:b1:x1:a1:ye",
        b"4:abc",
        b"i1eX",
    ] {
        assert!(bencode_parse(bad).is_err(), "accepted {bad:?}");
    }
    assert_eq!(bencode_parse(&[b'l'; 20]).err(), Some(Error::Depth));
}

#[test]
fn metainfo_info_hash_files_pieces_and_rejections() {
    let data = vec![0x5au8; 50_000];
    let single = parse_metainfo(&make_meta(true, b"file.bin", &data, 16 * 1024)).unwrap();
    assert!(single.single_file && !single.private);
    assert_eq!(single.total_length, 50_000);
    assert_eq!(single.num_pieces(), 4);
    assert_eq!(single.piece_size(3), Some(50_000 - 3 * 16 * 1024));
    assert_eq!(single.trackers, ["http://tracker.i2p:7070/announce"]);
    assert_eq!(single.files.len(), 1);
    assert_eq!(single.at_offset(20_000, 100).unwrap().1, 20_000);
    let multi = parse_metainfo(&make_meta(false, b"bundle", &data, 16 * 1024)).unwrap();
    assert!(!multi.single_file);
    assert_eq!(multi.files.len(), 2);
    assert_eq!(multi.files[0].path, ["dir", "a.bin"]);
    assert!(multi.files[1].padding);
    assert_eq!(multi.files[1].offset, 25_000);
    // Traversal component must fail closed.
    let mut traversal = make_meta(true, b"ok", &data, 16 * 1024);
    assert!(parse_metainfo(&traversal).is_ok());
    traversal = ti_bad_component(&data, b"..");
    assert_eq!(
        parse_metainfo(&traversal).err(),
        Some(Error::MalformedMetaInfo)
    );
    // Wrong piece count and oversized piece length.
    let bad_len = make_meta(true, b"ok", &data, 16 * 1024);
    let mut value = bencode_parse(&bad_len).unwrap();
    if let Bencode::Dict(map) = &mut value
        && let Some(Bencode::Dict(info)) = map.get_mut(&b"info"[..])
    {
        info.insert(b"piece length".to_vec(), Bencode::Int(1024));
    }
    assert!(parse_metainfo(&bencode_encode(&value).unwrap()).is_err());
}

fn ti_bad_component(data: &[u8], name: &[u8]) -> Vec<u8> {
    let pieces = data
        .chunks(16 * 1024)
        .flat_map(ghosts_i2p_crypto::symmetric::hash::sha1)
        .collect::<Vec<_>>();
    let info = dict(vec![
        (b"name", bytes(name)),
        (b"piece length", Bencode::Int(16 * 1024)),
        (b"pieces", bytes(&pieces)),
        (b"length", Bencode::Int(data.len() as i64)),
    ]);
    bencode_encode(&dict(vec![(b"info", info)])).unwrap()
}

#[test]
fn tracker_urls_responses_and_errors() {
    let req = TrackerRequest {
        info_hash: [0xab; 20],
        peer_id: "-GH0001-123456789012",
        uploaded: 10,
        downloaded: 20,
        left: 30,
        event: AnnounceEvent::Started,
        ip: Some("abc.i2p"),
        port: 6881,
        num_want: Some(25),
    };
    let url = build_tracker_url("http://tracker.i2p/announce", &req).unwrap();
    assert!(url.starts_with("http://tracker.i2p/announce?info_hash=%ab%ab"));
    assert!(url.contains("event=started"));
    assert!(url.contains("ip=abc.i2p"));
    assert!(build_tracker_url("ftp://bad/", &req).is_err());
    let peers_body = bencode_encode(&dict(vec![
        (b"interval", Bencode::Int(300)),
        (b"complete", Bencode::Int(5)),
        (b"incomplete", Bencode::Int(2)),
        (b"peers", bytes(&[7u8; 64])),
    ]))
    .unwrap();
    let parsed = parse_tracker_response(&peers_body).unwrap();
    assert_eq!(parsed.interval_ms, 300_000);
    assert_eq!(parsed.complete, 5);
    assert_eq!(parsed.peers, vec![[7u8; 32], [7u8; 32]]);
    let failure = bencode_encode(&dict(vec![(b"failure reason", bytes(b"no"))])).unwrap();
    assert_eq!(
        parse_tracker_response(&failure).unwrap().error.as_deref(),
        Some("no")
    );
    let compact = bencode_encode(&dict(vec![(b"peers", bytes(&[8, 8, 8, 8, 0, 80]))])).unwrap();
    let parsed = parse_tracker_response(&compact).unwrap();
    assert_eq!(parsed.ipv4_peers.len(), 1);
    assert_eq!(
        parse_tracker_response(
            &bencode_encode(&dict(vec![(b"interval", Bencode::Int(0))])).unwrap()
        )
        .unwrap_err(),
        Error::Tracker
    );
}

#[test]
fn peer_wire_handshake_messages_and_framer() {
    let handshake = PeerHandshake {
        info_hash: [1; 20],
        peer_id: [2; 20],
        reserved: [0; 8],
    };
    let raw = handshake.encode();
    assert_eq!(raw.len(), HANDSHAKE_LENGTH);
    assert_eq!(PeerHandshake::decode(&raw).unwrap(), handshake);
    assert_eq!(PeerHandshake::decode(&raw[..67]).err(), Some(Error::Peer));
    let request = BlockRequest {
        index: 2,
        begin: 0,
        length: 16384,
    };
    let piece = PeerMessage::Piece {
        index: 2,
        begin: 0,
        block: vec![3; 100],
    };
    let messages = vec![
        PeerMessage::KeepAlive,
        PeerMessage::Choke,
        PeerMessage::Unchoke,
        PeerMessage::Interested,
        PeerMessage::NotInterested,
        PeerMessage::Have(7),
        PeerMessage::Bitfield(vec![0x80]),
        PeerMessage::Request(request.clone()),
        piece.clone(),
        PeerMessage::Cancel(request.clone()),
        PeerMessage::HaveAll,
        PeerMessage::HaveNone,
        PeerMessage::SuggestPiece(8),
        PeerMessage::RejectRequest(request),
        PeerMessage::AllowedFast(9),
        PeerMessage::Port(6881),
        PeerMessage::Extended {
            id: 1,
            payload: vec![9],
        },
        PeerMessage::Unknown {
            id: 33,
            payload: vec![1, 2],
        },
    ];
    let mut stream = Vec::new();
    for message in &messages {
        stream.extend_from_slice(&encode_peer_message(message).unwrap());
    }
    let mut framer = PeerFramer::new(1);
    let mut decoded = Vec::new();
    for chunk in stream.chunks(7) {
        decoded.extend(framer.feed(chunk).unwrap());
    }
    assert_eq!(decoded, messages);
    assert_eq!(decode_peer_message(&[5, 1, 2], 1).err(), Some(Error::Peer));
    assert_eq!(
        encode_peer_message(&PeerMessage::Bitfield(Vec::new())).err(),
        Some(Error::Peer)
    );
}

#[test]
fn piece_state_bitfield_verification_and_block_bounds() {
    let data = vec![0x33u8; 40_000];
    let meta = parse_metainfo(&make_meta(true, b"file.bin", &data, 16 * 1024)).unwrap();
    let mut state = TorrentState::new(meta.clone());
    assert_eq!(state.next_piece(&[0xc0]), Some(0));
    assert!(state.apply_piece(0, &data[..16 * 1024]).unwrap());
    assert!(!state.apply_piece(0, &data[..16 * 1024]).unwrap());
    assert_eq!(state.next_piece(&[0xc0]), Some(1));
    assert!(state.apply_piece(1, &data[16 * 1024..32 * 1024]).unwrap());
    let last = &data[32 * 1024..];
    assert_eq!(
        state.apply_piece(2, &last[..last.len() - 1]).err(),
        Some(Error::Peer)
    );
    assert_eq!(state.apply_piece(2, &[0u8; 8]), Err(Error::Peer));
    state.complete();
    assert!(state.is_complete());
    assert_eq!(state.status, TorrentStatus::Seeding);
    assert_eq!(state.downloaded, 40_000);
    let mut other = TorrentState::new(meta.clone());
    assert!(!other.apply_bitfield(&[0x80]).unwrap());
    assert!(other.has_piece(0));
    assert_eq!(other.apply_bitfield(&[0x81]).err(), Some(Error::State));
    let request = BlockRequest {
        index: 0,
        begin: 16 * 1024 - 10,
        length: 11,
    };
    assert_eq!(
        validate_block_request(&meta, &request).err(),
        Some(Error::Peer)
    );
    let ok = BlockRequest {
        index: 0,
        begin: 0,
        length: 16384,
    };
    assert_eq!(validate_block_request(&meta, &ok), Ok(16384));
    assert!(percent_encode_bytes(b"a b").contains("%20"));
}

#[test]
fn magnet_metadata_resume_and_registry_lifecycle() {
    let magnet = parse_magnet(
        "magnet:?xt=urn:btih:0102030405060708090a0b0c0d0e0f1011121314&dn=My%20File&tr=http%3A%2F%2Ftracker.i2p%2Fannounce",
    )
    .unwrap();
    assert_eq!(magnet.info_hash[0], 1);
    assert_eq!(magnet.info_hash[19], 0x14);
    assert_eq!(magnet.name.as_deref(), Some("My File"));
    assert_eq!(magnet.trackers, ["http://tracker.i2p/announce"]);
    let uri = magnet.to_uri();
    let roundtrip = parse_magnet(&uri).unwrap();
    assert_eq!(roundtrip.info_hash, magnet.info_hash);
    assert!(parse_magnet("magnet:?xt=urn:btih:short").is_err());
    assert!(
        parse_magnet("magnet:?xt=urn:btih:0102030405060708090a0b0c0d0e0f1011121314&dn=..").is_err()
    );

    let data = vec![0x42u8; 30_000];
    let meta = parse_metainfo(&make_meta(true, b"file.bin", &data, 16 * 1024)).unwrap();
    let tf = meta.torrent_file_content().unwrap();
    assert_eq!(parse_metainfo(&tf).unwrap().info_hash, meta.info_hash);
    let info_bytes = meta.info_bytes.clone();
    let mut transfer = MetadataTransfer::new(meta.info_hash, info_bytes.len()).unwrap();
    assert_eq!(transfer.next_piece(), Some(0));
    let first_len = transfer.expected_piece_len(0).unwrap();
    assert_eq!(transfer.piece_data(0), None);
    assert_eq!(
        transfer.apply_piece(0, &info_bytes[..first_len - 1]).err(),
        Some(Error::Peer)
    );
    assert!(transfer.apply_piece(0, &info_bytes[..first_len]).unwrap());
    assert!(!transfer.apply_piece(0, &info_bytes[..first_len]).unwrap());
    assert_eq!(transfer.assemble().as_deref(), Some(info_bytes.as_slice()));
    assert_eq!(transfer.next_piece(), None);
    assert!(transfer.complete());
    let parsed = transfer.parse_metainfo().unwrap();
    assert_eq!(parsed.info_hash, meta.info_hash);
    assert_eq!(parsed.info_bytes, info_bytes);

    let first_piece = &data[..16 * 1024];
    let mut state = TorrentState::new(meta.clone());
    assert!(state.apply_piece(0, first_piece).unwrap());
    let resume = state.resume_bytes().to_vec();
    let mut restored = TorrentState::new(meta.clone());
    assert!(!restored.apply_resume(&resume).unwrap());
    assert!(restored.has_piece(0));
    let mut registry = TorrentRegistry::new();
    let (id1, created) = registry.add(meta.clone()).unwrap();
    assert!(created);
    let (id2, created) = registry.add(meta.clone()).unwrap();
    assert!(!created && id1 == id2);
    assert_eq!(registry.count(), 1);
    assert_eq!(registry.ids(), [1]);
    assert_eq!(registry.find_id(&meta.info_hash), Some(1));
    assert!(registry.get_mut(1).unwrap().apply_resume(&resume).is_ok());
    let tracker = parse_tracker_response(
        &bencode_encode(&dict(vec![(b"peers", bytes(&[9u8; 32]))])).unwrap(),
    )
    .unwrap();
    registry.get_mut(1).unwrap().apply_tracker(&tracker);
    assert_eq!(registry.get(1).unwrap().peers, vec![[9u8; 32]]);
    assert!(registry.stop(1));
    assert_eq!(registry.session_stats().0, 0);
    assert!(registry.start(1));
    assert_eq!(registry.session_stats().0, 1);
    assert!(registry.remove(1));
    assert!(!registry.remove(1));
    assert_eq!(registry.count(), 0);
}
