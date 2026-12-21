use ghosts_i2p_client::torrent::{
    Bencode, Error, PeerHandshake, PeerMessage, bencode_encode, encode_peer_message, parse_metainfo,
};
use ghosts_i2p_client::torrent_extensions::{
    EXTENSION_MSGID_UT_METADATA, EXTENSION_NAME_I2P_DHT, EXTENSION_NAME_I2P_PEX,
    EXTENSION_NAME_UT_METADATA, ExtendedHandshake, UtMetadataMessage,
};
use ghosts_i2p_client::torrent_magnet::{MetadataPeer, MetadataPeerEvent};
use std::collections::{BTreeMap, VecDeque};

fn metadata_torrent(pieces: usize) -> (Vec<u8>, Vec<u8>) {
    let mut piece_bytes = Vec::with_capacity(pieces * 20);
    for index in 0..pieces {
        piece_bytes.extend_from_slice(&[index as u8; 20]);
    }
    let mut info = BTreeMap::new();
    info.insert(b"length".to_vec(), Bencode::Int((pieces as i64) * 16_384));
    info.insert(b"name".to_vec(), Bencode::Bytes(b"large.bin".to_vec()));
    info.insert(b"piece length".to_vec(), Bencode::Int(16_384));
    info.insert(b"pieces".to_vec(), Bencode::Bytes(piece_bytes));
    let info_value = Bencode::Dict(info);
    let info_bytes = bencode_encode(&info_value).unwrap();
    let meta_bytes = bencode_encode(&Bencode::Dict(BTreeMap::from([(
        b"info".to_vec(),
        info_value,
    )])))
    .unwrap();
    (info_bytes, meta_bytes)
}

fn remote_handshake(info_hash: [u8; 20], bep10: bool) -> [u8; 68] {
    let mut reserved = [0u8; 8];
    if bep10 {
        reserved[5] = 0x10;
    }
    PeerHandshake {
        info_hash,
        peer_id: [4; 20],
        reserved,
    }
    .encode()
}

fn remote_extended(handshake: &ExtendedHandshake) -> Vec<u8> {
    encode_peer_message(&PeerMessage::Extended {
        id: 0,
        payload: handshake.encode().unwrap(),
    })
    .unwrap()
}

fn decode_outgoing(messages: &[Vec<u8>]) -> Vec<PeerMessage> {
    let mut out = Vec::new();
    for message in messages {
        let length = u32::from_be_bytes(message[..4].try_into().unwrap()) as usize;
        let payload = &message[4..4 + length];
        if payload.first() == Some(&20) {
            out.push(PeerMessage::Extended {
                id: payload[1],
                payload: payload[2..].to_vec(),
            });
        } else {
            out.push(ghosts_i2p_client::torrent::decode_peer_message(payload, 0).unwrap());
        }
    }
    out
}

#[test]
fn metadata_peer_requests_reassembles_and_verifies_info() {
    let (info_bytes, meta_bytes) = metadata_torrent(1000);
    assert!(info_bytes.len() > 16_384);
    let meta = parse_metainfo(&meta_bytes).unwrap();
    let info_hash = meta.info_hash;
    let mut peer = MetadataPeer::new(info_hash, [1; 20]);
    let initial = peer.queue_initial().unwrap();
    assert_eq!(initial.len(), 1);
    assert_eq!(initial[0], peer.handshake_bytes().to_vec());

    let batch = peer.receive(&remote_handshake(info_hash, true)).unwrap();
    assert!(batch
        .events
        .iter()
        .any(|event| matches!(event, MetadataPeerEvent::HandshakeCompleted { peer_id } if *peer_id == [4; 20])));
    let messages = decode_outgoing(&batch.outgoing);
    assert_eq!(messages.len(), 1);
    let PeerMessage::Extended { id: 0, payload } = &messages[0] else {
        panic!("expected local extended handshake");
    };
    let local = ExtendedHandshake::parse(payload).unwrap();
    assert_eq!(local.m.get(EXTENSION_NAME_UT_METADATA), Some(&1));
    assert_eq!(local.m.get(EXTENSION_NAME_I2P_PEX), Some(&2));
    assert_eq!(local.m.get(EXTENSION_NAME_I2P_DHT), Some(&3));
    assert_eq!(local.metadata_size, None);

    // Remote advertises its ut_metadata ID and metadata size.
    let mut m = BTreeMap::new();
    m.insert(EXTENSION_NAME_UT_METADATA.to_owned(), 7);
    m.insert(EXTENSION_NAME_I2P_PEX.to_owned(), 8);
    let remote = ExtendedHandshake {
        m,
        metadata_size: Some(info_bytes.len()),
        reqq: Some(64),
        version: Some("remote".to_owned()),
    };
    let batch = peer.receive(&remote_extended(&remote)).unwrap();
    assert!(batch.events.iter().any(|event| event
        == &MetadataPeerEvent::MetadataStarted {
            total_size: info_bytes.len()
        }));
    assert!(
        batch
            .events
            .iter()
            .any(|event| event == &MetadataPeerEvent::ExtendedHandshake(remote.clone()))
    );
    assert_eq!(peer.metadata_size(), Some(info_bytes.len()));
    let messages = decode_outgoing(&batch.outgoing);
    assert_eq!(messages.len(), 1);
    let PeerMessage::Extended { id, payload } = &messages[0] else {
        panic!("expected metadata request");
    };
    assert_eq!(*id, 7);
    assert_eq!(
        UtMetadataMessage::parse(payload).unwrap(),
        UtMetadataMessage::Request { piece: 0 }
    );

    // Feed metadata pieces until complete, verifying subsequent requests.
    let mut received = 0usize;
    let mut queue: VecDeque<UtMetadataMessage> = VecDeque::new();
    queue.push_back(UtMetadataMessage::Request { piece: 0 });
    while let Some(request) = queue.pop_front() {
        let UtMetadataMessage::Request { piece } = request else {
            break;
        };
        let reply = UtMetadataMessage::reply(&info_bytes, piece).unwrap();
        let batch = peer
            .receive(
                &encode_peer_message(&PeerMessage::Extended {
                    id: EXTENSION_MSGID_UT_METADATA,
                    payload: reply,
                })
                .unwrap(),
            )
            .unwrap();
        received += 1;
        let complete: Vec<_> = batch
            .events
            .iter()
            .filter_map(|event| match event {
                MetadataPeerEvent::MetadataComplete { meta } => Some(meta.clone()),
                _ => None,
            })
            .collect();
        if let Some(meta) = complete.first() {
            assert_eq!(meta.info_hash, info_hash);
            assert_eq!(meta.info_bytes, info_bytes);
            assert!(peer.completed());
            assert!(
                batch
                    .events
                    .iter()
                    .any(|event| matches!(event, MetadataPeerEvent::MetadataProgress { .. }))
            );
            break;
        }
        for message in decode_outgoing(&batch.outgoing) {
            let PeerMessage::Extended { id, payload } = message else {
                panic!("expected next request");
            };
            assert_eq!(id, 7);
            queue.push_back(UtMetadataMessage::parse(&payload).unwrap());
        }
    }
    assert_eq!(received, 2);
}

#[test]
fn metadata_peer_rejects_non_bep10_wrong_hash_and_handles_reject() {
    let (info_bytes, meta_bytes) = metadata_torrent(1000);
    let meta = parse_metainfo(&meta_bytes).unwrap();
    let mut peer = MetadataPeer::new([0x99; 20], [1; 20]);
    assert_eq!(
        peer.receive(&remote_handshake(meta.info_hash, true))
            .unwrap_err(),
        Error::Peer
    );
    let mut peer = MetadataPeer::new(meta.info_hash, [1; 20]);
    assert_eq!(
        peer.receive(&remote_handshake(meta.info_hash, false))
            .unwrap_err(),
        Error::Peer
    );
    let mut peer = MetadataPeer::new(meta.info_hash, [1; 20]);
    let batch = peer
        .receive(&remote_handshake(meta.info_hash, true))
        .unwrap();
    assert!(!batch.outgoing.is_empty());
    let mut m = BTreeMap::new();
    m.insert(EXTENSION_NAME_UT_METADATA.to_owned(), 3);
    let remote = ExtendedHandshake {
        m,
        metadata_size: Some(info_bytes.len()),
        reqq: None,
        version: None,
    };
    peer.receive(&remote_extended(&remote)).unwrap();
    let reject = UtMetadataMessage::Reject { piece: 0 }.encode().unwrap();
    let batch = peer
        .receive(
            &encode_peer_message(&PeerMessage::Extended {
                id: EXTENSION_MSGID_UT_METADATA,
                payload: reject,
            })
            .unwrap(),
        )
        .unwrap();
    assert!(
        batch
            .events
            .contains(&MetadataPeerEvent::MetadataRejected { piece: 0 })
    );
    assert!(!peer.completed());

    // Metadata data advances progress, and mismatched total_size fails closed.
    let data = UtMetadataMessage::Data {
        piece: 0,
        total_size: info_bytes.len(),
        data: info_bytes[..16_384].to_vec(),
    };
    let batch = peer
        .receive(
            &encode_peer_message(&PeerMessage::Extended {
                id: EXTENSION_MSGID_UT_METADATA,
                payload: data.encode().unwrap(),
            })
            .unwrap(),
        )
        .unwrap();
    assert!(batch.events.iter().any(|event| matches!(
        event,
        MetadataPeerEvent::MetadataProgress {
            received_pieces: 1,
            total_pieces: 2
        }
    )));
    assert!(!batch.outgoing.is_empty());
    assert!(!peer.completed());

    let mut mismatch = MetadataPeer::new(meta.info_hash, [2; 20]);
    mismatch
        .receive(&remote_handshake(meta.info_hash, true))
        .unwrap();
    let mut m2 = BTreeMap::new();
    m2.insert(EXTENSION_NAME_UT_METADATA.to_owned(), 2);
    mismatch
        .receive(&remote_extended(&ExtendedHandshake {
            m: m2,
            metadata_size: Some(info_bytes.len()),
            reqq: None,
            version: None,
        }))
        .unwrap();
    let wrong = UtMetadataMessage::Data {
        piece: 0,
        total_size: info_bytes.len() + 1,
        data: info_bytes[..16_384].to_vec(),
    }
    .encode()
    .unwrap();
    assert_eq!(
        mismatch
            .receive(
                &encode_peer_message(&PeerMessage::Extended {
                    id: EXTENSION_MSGID_UT_METADATA,
                    payload: wrong,
                })
                .unwrap(),
            )
            .unwrap_err(),
        Error::Peer
    );
}
