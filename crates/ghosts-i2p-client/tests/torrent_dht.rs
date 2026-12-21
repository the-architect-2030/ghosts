use ghosts_i2p_client::torrent::{Bencode, Error, bencode_encode};
use ghosts_i2p_client::torrent_dht::*;
use std::collections::BTreeMap;
use std::fs;

fn node(seed: u8, tail_seed: u8, port: u16) -> (DhtNodeInfo, DhtNode) {
    let mut peer = [0u8; 32];
    peer[0] = seed;
    peer[4] = 0x31;
    peer[5] = 0x42;
    peer[31] = seed.wrapping_mul(3);
    let id = derive_node_id(&peer, port, [tail_seed; 14]);
    let info = DhtNodeInfo { id, peer, port };
    (info, DhtNode::new(info, 100).unwrap())
}
fn temp_path(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "ghosts-i2p-torrent-dht-{}-{name}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir.join("store.dht")
}

#[test]
fn node_id_derivation_info_codec_and_verification() {
    let peer = [0x12u8; 32];
    let id = derive_node_id(&peer, 6881, [0xabu8; 14]);
    assert!(verify_node_id(&id, &peer, 6881));
    assert!(!verify_node_id(&id, &peer, 6882));
    let mut other_peer = peer;
    other_peer[0] ^= 1;
    assert!(!verify_node_id(&id, &other_peer, 6881));
    assert_eq!(&id[..4], &peer[..4]);
    assert_eq!(id[4], peer[4] ^ 0x1a);
    assert_eq!(id[5], peer[5] ^ 0xe1);
    assert_eq!(&id[6..], &[0xab; 14]);

    let info = DhtNodeInfo {
        id,
        peer,
        port: 6881,
    };
    let encoded = info.encode();
    assert_eq!(encoded.len(), 54);
    assert_eq!(&encoded[..20], &id);
    assert_eq!(&encoded[20..52], &peer);
    assert_eq!(&encoded[52..54], &6881u16.to_be_bytes());
    assert_eq!(DhtNodeInfo::decode(&encoded).unwrap(), info);
    assert!(DhtNodeInfo::decode(&encoded[..53]).is_err());
    let mut bad = encoded;
    bad[52] ^= 1;
    assert_eq!(DhtNodeInfo::decode(&bad).unwrap_err(), Error::Peer);
    assert_eq!(
        DhtNode::new(DhtNodeInfo { id, peer, port: 1 }, 0).unwrap_err(),
        Error::Peer
    );
}

#[test]
fn routing_table_add_split_closest_update_remove_and_expiry() {
    let our_peer = [0u8; 32];
    let our_id = derive_node_id(&our_peer, 6881, [0u8; 14]);
    let mut table = RoutingTable::new(our_id, 0);
    assert_eq!(table.our_node(), our_id);
    assert_eq!(table.bucket_count(), 1);
    assert!(!table.add(
        DhtNodeInfo {
            id: our_id,
            peer: our_peer,
            port: 6881
        },
        1
    ));

    let mut first = None;
    for index in 0..8u8 {
        let mut peer = [0u8; 32];
        peer[0] = 0x10 + index;
        let id = derive_node_id(&peer, 7000 + u16::from(index), [index; 14]);
        let info = DhtNodeInfo {
            id,
            peer,
            port: 7000 + u16::from(index),
        };
        assert!(table.add(info, 10));
        if first.is_none() {
            first = Some(info);
        }
    }
    assert_eq!(table.node_count(), 8);
    assert_eq!(table.bucket_count(), 1);
    // Existing node updates its timestamp and bucket timestamp.
    let first = first.unwrap();
    assert!(table.add(first, 50));
    assert_eq!(table.get(&first.id).unwrap().last_seen, 50);

    // A 0x90-prefixed node splits the full root bucket.
    let mut peer = [0u8; 32];
    peer[0] = 0x90;
    let high_id = derive_node_id(&peer, 8000, [1; 14]);
    let high = DhtNodeInfo {
        id: high_id,
        peer,
        port: 8000,
    };
    assert!(table.add(high, 20));
    assert_eq!(table.node_count(), 9);
    assert!(table.bucket_count() >= 2);
    let closest = table.find_bucket_nodes(&high_id, 8);
    assert_eq!(closest.first(), Some(&high));

    // A low-prefix node forces further splitting until the 0x08 bucket exists.
    let mut peer = [0u8; 32];
    peer[0] = 0x08;
    let low_id = derive_node_id(&peer, 8100, [2; 14]);
    let low = DhtNodeInfo {
        id: low_id,
        peer,
        port: 8100,
    };
    assert!(table.add(low, 20));
    assert_eq!(table.node_count(), 10);
    assert_eq!(closest_len(&table, &high_id), 1);
    assert!(table.remove(&low_id));
    assert!(!table.remove(&low_id));
    assert_eq!(table.node_count(), 9);
    assert_eq!(table.nodes().len(), 9);
    assert!(table.delete_expired(1000, 100) <= 9);
    // Nodes with last_seen fresh survive with a wider expiry.
    let fresh = table.delete_expired(200, 1000);
    assert_eq!(fresh, 0);
}

fn closest_len(table: &RoutingTable, id: &NodeId) -> usize {
    table.find_bucket_nodes(id, MAX_DHT_NODES_IN_PACKET).len()
}

#[test]
fn dht_torrent_peers_and_krpc_messages_roundtrip() {
    let a = [0xaau8; 32];
    let b = [0xbbu8; 32];
    let mut peers = DhtTorrentPeers::default();
    assert!(peers.add(a, 10));
    assert!(!peers.add(a, 20));
    assert!(peers.add(b, 30));
    assert_eq!(peers.peers(30, 25), vec![a, b]);
    assert_eq!(peers.peers(46, 25), vec![b]);
    assert!(!peers.cleanup(46, 25));
    assert!(peers.cleanup(60, 25));
    let mut peers = DhtTorrentPeers::default();
    peers.add(a, 0);
    peers.add(b, 0);
    let encoded = peers.encode_bencoded().unwrap();
    let parsed = DhtTorrentPeers::parse_bencoded(&encoded).unwrap();
    assert_eq!(parsed.peers(0, 1000), vec![a, b]);
    assert!(DhtTorrentPeers::parse_bencoded(b"not-list").is_err());
    assert!(DhtTorrentPeers::parse_bencoded(b"l1:ae").is_err());

    let (info, _) = node(1, 9, 6881);
    let (info2, _) = node(2, 8, 6882);
    let id = info.id;
    let queries = [
        KrpcQuery::Ping { id },
        KrpcQuery::FindNode {
            id,
            target: info2.id,
        },
        KrpcQuery::GetPeers {
            id,
            info_hash: [0x33; 20],
        },
        KrpcQuery::AnnouncePeer {
            id,
            info_hash: [0x44; 20],
            token: [0x55; 8],
        },
    ];
    for query in queries {
        let message = KrpcMessage::Query {
            transaction: vec![1, 2, 3, 4, 5, 6, 7, 8],
            query,
        };
        let encoded = message.encode().unwrap();
        assert_eq!(KrpcMessage::parse(&encoded).unwrap(), message);
    }
    let responses = [
        KrpcResponse {
            id,
            token: None,
            values: Vec::new(),
            nodes: Vec::new(),
        },
        KrpcResponse {
            id,
            token: Some([0x66; 8]),
            values: vec![[0x77; 32]],
            nodes: Vec::new(),
        },
        KrpcResponse {
            id,
            token: Some([0x88; 8]),
            values: Vec::new(),
            nodes: vec![info, info2],
        },
    ];
    for response in responses {
        let message = KrpcMessage::Response {
            transaction: vec![9; 8],
            response,
        };
        let encoded = message.encode().unwrap();
        assert_eq!(KrpcMessage::parse(&encoded).unwrap(), message);
    }
    let error = KrpcMessage::Error {
        transaction: vec![7; 8],
        code: 201,
        message: "error".to_owned(),
    };
    assert_eq!(KrpcMessage::parse(&error.encode().unwrap()).unwrap(), error);

    assert!(
        KrpcMessage::Query {
            transaction: vec![],
            query: KrpcQuery::Ping { id },
        }
        .encode()
        .is_err()
    );
    assert!(KrpcMessage::parse(b"invalid").is_err());
    assert!(KrpcMessage::parse(b"de").is_err());
    // Invalid node info bytes inside a response are rejected.
    let mut map = BTreeMap::new();
    let mut r = BTreeMap::new();
    r.insert(b"id".to_vec(), Bencode::Bytes(vec![0; 20]));
    r.insert(b"nodes".to_vec(), Bencode::Bytes(vec![0; 54]));
    map.insert(b"r".to_vec(), Bencode::Dict(r));
    map.insert(b"t".to_vec(), Bencode::Bytes(vec![1; 8]));
    map.insert(b"y".to_vec(), Bencode::Bytes(b"r".to_vec()));
    let raw = bencode_encode(&Bencode::Dict(map)).unwrap();
    assert!(KrpcMessage::parse(&raw).is_err());
}

#[test]
fn dht_store_save_load_and_bounds() {
    let path = temp_path("store");
    let our_peer = [0x55u8; 32];
    let our_id = derive_node_id(&our_peer, 6881, [7; 14]);
    let mut table = RoutingTable::new(our_id, 0);
    let (info1, _) = node(1, 1, 7001);
    let (info2, _) = node(2, 2, 7002);
    assert!(table.add(info1, 10));
    assert!(table.add(info2, 10));
    let store = DhtStore {
        node_id: our_id,
        port: 6881,
        table,
    };
    let written = save_dht_store(&path, &our_peer, &store).unwrap();
    assert_eq!(written, 3 * MAX_NODE_INFO_LEN);
    let loaded = load_dht_store(&path, &our_peer, [0; 20], 0, 50).unwrap();
    assert_eq!(loaded.node_id, our_id);
    assert_eq!(loaded.port, 6881);
    assert_eq!(loaded.table.node_count(), 2);
    assert!(loaded.table.get(&info1.id).is_some());
    assert!(loaded.table.get(&info2.id).is_some());

    // A different local peer does not adopt the leading record.
    let other_peer = [0x66u8; 32];
    let fallback_id = derive_node_id(&other_peer, 9000, [3; 14]);
    let loaded = load_dht_store(&path, &other_peer, fallback_id, 9000, 50).unwrap();
    assert_eq!(loaded.node_id, fallback_id);
    assert_eq!(loaded.port, 9000);
    assert_eq!(loaded.table.node_count(), 3);

    fs::write(&path, vec![0u8; 55]).unwrap();
    assert!(load_dht_store(&path, &our_peer, our_id, 6881, 0).is_err());
    fs::write(
        &path,
        vec![0u8; (MAX_ROUTING_NODES + 2) * MAX_NODE_INFO_LEN],
    )
    .unwrap();
    assert_eq!(
        load_dht_store(&path, &our_peer, our_id, 6881, 0).unwrap_err(),
        Error::Limit
    );
    // Saving a mismatched node-ID/peer/port pair fails closed.
    let bad = DhtStore {
        node_id: [0; 20],
        port: 1,
        table: RoutingTable::new([0; 20], 0),
    };
    assert_eq!(
        save_dht_store(&path, &our_peer, &bad).unwrap_err(),
        Error::Peer
    );
    let _ = fs::remove_file(&path);
    let _ = fs::remove_dir(path.parent().unwrap());
}
