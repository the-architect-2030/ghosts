use ghosts_i2p_client::torrent::{
    Bencode, BlockRequest, Error, PeerHandshake, PeerMessage, bencode_encode, encode_peer_message,
    parse_metainfo,
};
use ghosts_i2p_client::torrent_peer::{PeerEvent, PeerTransfer};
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
fn make_torrent(data: &[u8], piece_len: u32) -> Vec<u8> {
    let mut pieces = Vec::new();
    for chunk in data.chunks(piece_len as usize) {
        pieces.extend_from_slice(&ghosts_i2p_crypto::symmetric::hash::sha1(chunk));
    }
    let info = dict(vec![
        (b"name", bytes(b"file.bin")),
        (b"piece length", Bencode::Int(i64::from(piece_len))),
        (b"pieces", bytes(&pieces)),
        (b"length", Bencode::Int(data.len() as i64)),
    ]);
    bencode_encode(&dict(vec![(b"info", info)])).unwrap()
}
fn flatten(messages: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for message in messages {
        out.extend_from_slice(message);
    }
    out
}

#[test]
fn peer_transfer_seeder_leecher_exchange_verifies_pieces() {
    let data: Vec<u8> = (0..30_000u32).map(|i| ((i * 3) % 251) as u8).collect();
    let meta = parse_metainfo(&make_torrent(&data, 16 * 1024)).unwrap();
    assert_eq!(meta.pieces.len(), 2);
    let seeder_id = [1u8; 20];
    let leecher_id = [2u8; 20];
    let mut seeder = PeerTransfer::new(&meta, seeder_id, vec![0xc0]).unwrap();
    let mut leecher = PeerTransfer::new(&meta, leecher_id, vec![0x00]).unwrap();
    assert!(seeder.own_has_piece(0));
    assert!(!leecher.own_has_piece(0));
    assert!(!leecher.established());

    let seeder_initial = flatten(&seeder.queue_initial().unwrap());
    let leecher_initial = flatten(&leecher.queue_initial().unwrap());
    assert!(leecher.queue_initial().unwrap().is_empty());

    // Seeder receives leecher handshake, empty bitfield and Interested.
    let seeder_batch = seeder.receive(&leecher_initial).unwrap();
    assert!(seeder.established());
    assert_eq!(seeder.remote_peer_id(), Some(leecher_id));
    assert!(seeder.remote_interested());
    assert!(!seeder.am_choking());
    assert!(seeder_batch.events.contains(&PeerEvent::Interested));
    assert!(!seeder_batch.outgoing.is_empty());

    // Leecher receives seeder handshake + complete bitfield; still choked.
    let leecher_batch = leecher.receive(&seeder_initial).unwrap();
    assert!(leecher.established());
    assert_eq!(leecher.remote_peer_id(), Some(seeder_id));
    assert!(leecher.remote_has_piece(0) && leecher.remote_has_piece(1));
    assert!(leecher.remote_choked());
    assert!(leecher.pending_requests().is_empty());
    assert!(leecher_batch.events.iter().any(
        |event| matches!(event, PeerEvent::HandshakeCompleted { peer_id } if *peer_id == seeder_id)
    ));

    // Seeder's Unchoke lets the leecher pipeline both piece requests.
    let unchoke = flatten(&seeder_batch.outgoing);
    let leecher_batch = leecher.receive(&unchoke).unwrap();
    assert!(leecher_batch.events.contains(&PeerEvent::Unchoked));
    assert!(!leecher.remote_choked());
    assert_eq!(leecher.pending_requests().len(), 2);
    let requests = leecher.pending_requests().to_vec();
    assert!(requests.contains(&BlockRequest {
        index: 0,
        begin: 0,
        length: 16_384
    }));
    assert!(requests.contains(&BlockRequest {
        index: 1,
        begin: 0,
        length: 30_000 - 16_384
    }));

    // Seeder decodes requests and emits upload events for both blocks.
    let seeder_batch = seeder.receive(&flatten(&leecher_batch.outgoing)).unwrap();
    let requested: Vec<BlockRequest> = seeder_batch
        .events
        .iter()
        .filter_map(|event| match event {
            PeerEvent::BlockRequested(block) => Some(block.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(requested, requests);
    let mut responses = Vec::new();
    for request in &requested {
        let piece_start = request.index as usize * 16 * 1024;
        let start = piece_start + request.begin as usize;
        let block = data[start..start + request.length as usize].to_vec();
        responses.extend_from_slice(
            &encode_peer_message(&PeerMessage::Piece {
                index: request.index,
                begin: request.begin,
                block,
            })
            .unwrap(),
        );
    }
    let leecher_batch = leecher.receive(&responses).unwrap();
    let verified: Vec<(u32, Vec<u8>)> = leecher_batch
        .events
        .iter()
        .filter_map(|event| match event {
            PeerEvent::PieceVerified { index, data } => Some((*index, data.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(verified.len(), 2);
    assert_eq!(verified[0].0, 0);
    assert_eq!(verified[0].1, data[..16 * 1024]);
    assert_eq!(verified[1].0, 1);
    assert_eq!(verified[1].1, data[16 * 1024..]);
    assert!(leecher.own_has_piece(0) && leecher.own_has_piece(1));
    assert_eq!(leecher.own_bitfield(), &[0xc0]);
    assert!(!leecher.am_interested());
    assert!(leecher.pending_requests().is_empty());
    // Leecher sent Have notifications and NotInterested; seeder applies them.
    let seeder_batch = seeder.receive(&flatten(&leecher_batch.outgoing)).unwrap();
    assert!(seeder.remote_has_piece(0) && seeder.remote_has_piece(1));
    assert!(!seeder.remote_interested());
    assert!(seeder_batch.events.contains(&PeerEvent::NotInterested));
}

#[test]
fn peer_transfer_rejects_bad_handshake_bitfield_piece_and_requests() {
    let data = vec![0x77u8; 16 * 1024];
    let meta = parse_metainfo(&make_torrent(&data, 16 * 1024)).unwrap();
    let mut leecher = PeerTransfer::new(&meta, [9; 20], vec![0]).unwrap();
    let wrong = PeerHandshake {
        info_hash: [0x99; 20],
        peer_id: [1; 20],
        reserved: [0; 8],
    }
    .encode();
    assert_eq!(leecher.receive(&wrong).unwrap_err(), Error::Peer);

    // Wrong bitfield length and spare bits fail closed.
    let mut stream = leecher.handshake_bytes().to_vec();
    stream.extend_from_slice(&encode_peer_message(&PeerMessage::Bitfield(vec![0, 0])).unwrap());
    let mut leecher = PeerTransfer::new(&meta, [9; 20], vec![0]).unwrap();
    assert_eq!(leecher.receive(&stream).unwrap_err(), Error::Peer);

    let two_piece_data = vec![0x11u8; 20_000];
    let two_meta = parse_metainfo(&make_torrent(&two_piece_data, 16 * 1024)).unwrap();
    let mut spare = PeerTransfer::new(&two_meta, [9; 20], vec![0]).unwrap();
    let mut stream = spare.handshake_bytes().to_vec();
    stream.extend_from_slice(&encode_peer_message(&PeerMessage::Bitfield(vec![0x81])).unwrap());
    assert_eq!(spare.receive(&stream).unwrap_err(), Error::Peer);

    // Construct a valid handshake+bitfield+unchoke from a fake seeder.
    let seeder_handshake = PeerHandshake {
        info_hash: meta.info_hash,
        peer_id: [3; 20],
        reserved: [0; 8],
    }
    .encode();
    let mut setup = seeder_handshake.to_vec();
    setup.extend_from_slice(&encode_peer_message(&PeerMessage::Bitfield(vec![0x80])).unwrap());
    setup.extend_from_slice(&encode_peer_message(&PeerMessage::Unchoke).unwrap());
    let mut leecher = PeerTransfer::new(&meta, [9; 20], vec![0]).unwrap();
    let batch = leecher.receive(&setup).unwrap();
    assert!(
        batch
            .events
            .iter()
            .any(|event| event == &PeerEvent::Unchoked)
    );
    assert_eq!(leecher.pending_requests().len(), 1);

    // Corrupt piece is rejected, not marked complete, and requested again.
    let corrupt = vec![0u8; 16 * 1024];
    let piece = encode_peer_message(&PeerMessage::Piece {
        index: 0,
        begin: 0,
        block: corrupt,
    })
    .unwrap();
    let batch = leecher.receive(&piece).unwrap();
    assert!(
        batch
            .events
            .iter()
            .any(|event| event == &PeerEvent::PieceRejected { index: 0 })
    );
    assert!(!leecher.own_has_piece(0));
    assert_eq!(leecher.pending_requests().len(), 1);

    // Invalid request length (zero) fails protocol validation.
    let mut bad_request = leecher.handshake_bytes().to_vec();
    bad_request.extend_from_slice(
        &encode_peer_message(&PeerMessage::Request(BlockRequest {
            index: 0,
            begin: 0,
            length: 0,
        }))
        .unwrap(),
    );
    let mut receiver = PeerTransfer::new(&meta, [8; 20], vec![0x80]).unwrap();
    assert_eq!(receiver.receive(&bad_request).unwrap_err(), Error::Peer);

    // Invalid own bitfield constructor state is rejected.
    assert_eq!(
        PeerTransfer::new(&meta, [9; 20], vec![0x01]).err(),
        Some(Error::State)
    );
    // RejectRequest clears the in-flight slot and allows a new request.
    let mut rejecting = PeerTransfer::new(&meta, [9; 20], vec![0]).unwrap();
    let batch = rejecting.receive(&setup).unwrap();
    assert_eq!(rejecting.pending_requests().len(), 1);
    assert!(!batch.outgoing.is_empty());
    let reject = encode_peer_message(&PeerMessage::RejectRequest(BlockRequest {
        index: 0,
        begin: 0,
        length: 16_384,
    }))
    .unwrap();
    let batch = rejecting.receive(&reject).unwrap();
    assert!(
        batch
            .events
            .iter()
            .any(|event| matches!(event, PeerEvent::RequestRejected(_)))
    );
    assert_eq!(rejecting.pending_requests().len(), 1);
}

#[test]
fn peer_transfer_negotiates_bep10_and_decodes_extensions() {
    use ghosts_i2p_client::torrent::{PeerFramer, PeerHandshake};
    use ghosts_i2p_client::torrent_extensions::{
        ExtendedHandshake, I2pDhtPorts, UtMetadataMessage, encode_i2p_dht, encode_i2p_pex,
        parse_i2p_dht, parse_i2p_pex,
    };
    let data = vec![0x42u8; 16 * 1024];
    let meta = parse_metainfo(&make_torrent(&data, 16 * 1024)).unwrap();
    let mut transfer = PeerTransfer::new(&meta, [9; 20], vec![0]).unwrap();
    assert_ne!(transfer.handshake_bytes()[25] & 0x10, 0);

    let remote_handshake = PeerHandshake {
        info_hash: meta.info_hash,
        peer_id: [3; 20],
        reserved: [0, 0, 0, 0, 0, 0x10, 0, 0],
    }
    .encode();
    let batch = transfer.receive(&remote_handshake).unwrap();
    assert!(
        batch
            .events
            .iter()
            .any(|event| matches!(event, PeerEvent::HandshakeCompleted { .. }))
    );
    let mut framer = PeerFramer::new(1);
    let messages = framer.feed(&flatten(&batch.outgoing)).unwrap();
    assert_eq!(messages.len(), 1);
    let PeerMessage::Extended { id, payload } = &messages[0] else {
        panic!("expected local extended handshake");
    };
    assert_eq!(*id, 0);
    let local = ExtendedHandshake::parse(payload).unwrap();
    assert_eq!(local.m.get("ut_metadata"), Some(&1));
    assert_eq!(local.m.get("i2p_pex"), Some(&2));
    assert_eq!(local.m.get("i2p_dht"), Some(&3));
    assert_eq!(local.metadata_size, Some(meta.info_bytes.len()));

    // Remote handshake mapping is parsed and exposed.
    let mut m = std::collections::BTreeMap::new();
    m.insert("ut_metadata".to_owned(), 5);
    m.insert("i2p_pex".to_owned(), 6);
    m.insert("i2p_dht".to_owned(), 7);
    let remote = ExtendedHandshake {
        m,
        metadata_size: Some(meta.info_bytes.len()),
        reqq: Some(128),
        version: Some("i2pd".to_owned()),
    };
    transfer.set_dht_ports(Some(I2pDhtPorts {
        port: 7000,
        rport: Some(7001),
    }));
    transfer.set_known_pex_peers(&[[0x44; 32]]);
    let remote_msg = encode_peer_message(&PeerMessage::Extended {
        id: 0,
        payload: remote.encode().unwrap(),
    })
    .unwrap();
    let batch = transfer.receive(&remote_msg).unwrap();
    assert_eq!(transfer.remote_extensions(), Some(&remote));
    assert!(
        batch
            .events
            .iter()
            .any(|event| event == &PeerEvent::ExtendedHandshake(remote.clone()))
    );
    let advertised = framer.feed(&flatten(&batch.outgoing)).unwrap();
    let mut saw_ports = false;
    let mut saw_pex = false;
    for message in advertised {
        let PeerMessage::Extended { id, payload } = message else {
            panic!("expected extended message");
        };
        match id {
            6 => {
                assert_eq!(parse_i2p_pex(&payload).unwrap(), vec![[0x44; 32]]);
                saw_pex = true;
            }
            7 => {
                assert_eq!(
                    parse_i2p_dht(&payload).unwrap(),
                    I2pDhtPorts {
                        port: 7000,
                        rport: Some(7001)
                    }
                );
                saw_ports = true;
            }
            _ => panic!("unexpected extended id {id}"),
        }
    }
    assert!(saw_ports && saw_pex);

    let metadata_request = UtMetadataMessage::Request { piece: 0 }.encode().unwrap();
    let batch = transfer
        .receive(
            &encode_peer_message(&PeerMessage::Extended {
                id: 1,
                payload: metadata_request,
            })
            .unwrap(),
        )
        .unwrap();
    assert!(
        batch
            .events
            .iter()
            .any(|event| event == &PeerEvent::UtMetadata(UtMetadataMessage::Request { piece: 0 }))
    );
    let response_frames = framer.feed(&flatten(&batch.outgoing)).unwrap();
    let Some(PeerMessage::Extended { id, payload }) = response_frames.first() else {
        panic!("expected ut_metadata reply");
    };
    assert_eq!(*id, 5); // remote-advertised ID
    let UtMetadataMessage::Data {
        piece,
        total_size,
        data,
    } = UtMetadataMessage::parse(payload).unwrap()
    else {
        panic!("expected metadata data reply");
    };
    assert_eq!(piece, 0);
    assert_eq!(total_size, meta.info_bytes.len());
    assert_eq!(data, meta.info_bytes);

    let pex_payload = encode_i2p_pex(&[[0x55; 32]]).unwrap();
    let batch = transfer
        .receive(
            &encode_peer_message(&PeerMessage::Extended {
                id: 2,
                payload: pex_payload,
            })
            .unwrap(),
        )
        .unwrap();
    assert_eq!(
        parse_i2p_pex(&encode_i2p_pex(&[[0x55; 32]]).unwrap()).unwrap(),
        vec![[0x55; 32]]
    );
    assert!(
        batch
            .events
            .iter()
            .any(|event| event == &PeerEvent::Pex(vec![[0x55; 32]]))
    );

    let ports = I2pDhtPorts {
        port: 6881,
        rport: Some(6882),
    };
    let dht_payload = encode_i2p_dht(ports).unwrap();
    assert_eq!(parse_i2p_dht(&dht_payload).unwrap(), ports);
    let batch = transfer
        .receive(
            &encode_peer_message(&PeerMessage::Extended {
                id: 3,
                payload: dht_payload,
            })
            .unwrap(),
        )
        .unwrap();
    assert!(
        batch
            .events
            .iter()
            .any(|event| event == &PeerEvent::DhtPorts(ports))
    );
    let batch = transfer
        .receive(
            &encode_peer_message(&PeerMessage::Extended {
                id: 99,
                payload: vec![1, 2],
            })
            .unwrap(),
        )
        .unwrap();
    assert!(batch.events.is_empty());
    assert!(
        transfer
            .receive(
                &encode_peer_message(&PeerMessage::Extended {
                    id: 0,
                    payload: b"invalid".to_vec(),
                })
                .unwrap()
            )
            .is_err()
    );

    // A peer without the BEP10 reserved bit gets no unsolicited extended
    // handshake, and disabling DHT removes the local i2p_dht entry.
    let mut plain = PeerTransfer::new(&meta, [8; 20], vec![0]).unwrap();
    plain.set_dht_enabled(false);
    let plain_handshake = PeerHandshake {
        info_hash: meta.info_hash,
        peer_id: [4; 20],
        reserved: [0; 8],
    }
    .encode();
    let batch = plain.receive(&plain_handshake).unwrap();
    assert!(batch.outgoing.is_empty());
    let no_dht = ExtendedHandshake::local(Some(meta.info_bytes.len()), false)
        .encode()
        .unwrap();
    assert!(
        !ExtendedHandshake::parse(&no_dht)
            .unwrap()
            .m
            .contains_key("i2p_dht")
    );
}

#[test]
fn peer_transfer_bep6_fast_extension_flags_have_all_none_and_suggest() {
    use ghosts_i2p_client::torrent::{PeerFramer, PeerHandshake};
    let data = vec![0x31u8; 16 * 1024];
    let meta = parse_metainfo(&make_torrent(&data, 16 * 1024)).unwrap();
    let fast_handshake = PeerHandshake {
        info_hash: meta.info_hash,
        peer_id: [7; 20],
        reserved: [0, 0, 0, 0, 0, 0, 0, 0x04],
    }
    .encode();
    let mut leecher = PeerTransfer::new(&meta, [1; 20], vec![0]).unwrap();
    assert_ne!(leecher.handshake_bytes()[27] & 0x04, 0);
    let batch = leecher.receive(&fast_handshake).unwrap();
    assert!(
        batch
            .events
            .iter()
            .any(|event| matches!(event, PeerEvent::HandshakeCompleted { .. }))
    );
    assert!(leecher.remote_supports_fast());
    let initial = leecher.queue_initial().unwrap();
    assert_eq!(initial.len(), 3); // handshake + HaveNone + Interested
    let mut framer = PeerFramer::new(1);
    let messages = framer.feed(&flatten(&initial[1..])).unwrap();
    assert!(matches!(
        messages.as_slice(),
        [PeerMessage::HaveNone, PeerMessage::Interested]
    ));

    let mut seeder = PeerTransfer::new(&meta, [2; 20], vec![0x80]).unwrap();
    seeder.receive(&fast_handshake).unwrap();
    let initial = seeder.queue_initial().unwrap();
    let messages = PeerFramer::new(1).feed(&flatten(&initial[1..])).unwrap();
    assert_eq!(messages, vec![PeerMessage::HaveAll]);

    // Remote fast messages update fast state and emit events.
    let have_all = encode_peer_message(&PeerMessage::HaveAll).unwrap();
    leecher.receive(&have_all).unwrap();
    assert!(leecher.remote_has_piece(0));
    let suggest = encode_peer_message(&PeerMessage::SuggestPiece(0)).unwrap();
    let batch = leecher.receive(&suggest).unwrap();
    assert!(batch.events.contains(&PeerEvent::SuggestedPiece(0)));
    assert_eq!(leecher.suggested_piece(), Some(0));
    let allowed = encode_peer_message(&PeerMessage::AllowedFast(0)).unwrap();
    let batch = leecher.receive(&allowed).unwrap();
    assert!(batch.events.contains(&PeerEvent::AllowedFast(0)));
    let have_none = encode_peer_message(&PeerMessage::HaveNone).unwrap();
    leecher.receive(&have_none).unwrap();
    assert!(!leecher.remote_has_piece(0));
    let bad_suggest = encode_peer_message(&PeerMessage::SuggestPiece(99)).unwrap();
    let batch = leecher.receive(&bad_suggest).unwrap();
    assert!(batch.events.contains(&PeerEvent::SuggestedPiece(99)));
    assert_eq!(leecher.suggested_piece(), Some(0));
    // A non-fast peer is reported accurately.
    let mut plain = PeerTransfer::new(&meta, [3; 20], vec![0]).unwrap();
    plain
        .receive(
            &PeerHandshake {
                info_hash: meta.info_hash,
                peer_id: [8; 20],
                reserved: [0; 8],
            }
            .encode(),
        )
        .unwrap();
    assert!(!plain.remote_supports_fast());
}
