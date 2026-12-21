use ghosts_i2p_client::torrent::{Bencode, Error, REQUEST_BLOCK_SIZE, bencode_encode};
use ghosts_i2p_client::torrent_extensions::*;

#[test]
fn extended_handshake_roundtrip_and_validation() {
    let local = ExtendedHandshake::local(Some(30_000), true);
    let encoded = local.encode().unwrap();
    let parsed = ExtendedHandshake::parse(&encoded).unwrap();
    assert_eq!(parsed, local);
    assert_eq!(parsed.m.get("ut_metadata"), Some(&1));
    assert_eq!(parsed.m.get("i2p_pex"), Some(&2));
    assert_eq!(parsed.m.get("i2p_dht"), Some(&3));
    assert_eq!(parsed.metadata_size, Some(30_000));
    assert_eq!(parsed.reqq, Some(DEFAULT_REQQ));
    assert_eq!(parsed.version.as_deref(), Some("ghosts-i2p"));

    let no_dht = ExtendedHandshake::local(None, false);
    let parsed = ExtendedHandshake::parse(&no_dht.encode().unwrap()).unwrap();
    assert!(!parsed.m.contains_key("i2p_dht"));
    assert_eq!(parsed.metadata_size, None);

    // Dictionary with unknown keys and clamped reqq/zero metadata_size parses.
    let mut extensions = std::collections::BTreeMap::new();
    extensions.insert(b"ut_metadata".to_vec(), Bencode::Int(9));
    let mut root = std::collections::BTreeMap::new();
    root.insert(b"m".to_vec(), Bencode::Dict(extensions));
    root.insert(b"reqq".to_vec(), Bencode::Int(999_999));
    root.insert(b"metadata_size".to_vec(), Bencode::Int(0));
    root.insert(b"v".to_vec(), Bencode::Bytes(b"abc".to_vec()));
    root.insert(b"zzz".to_vec(), Bencode::Int(1));
    let raw = bencode_encode(&Bencode::Dict(root)).unwrap();
    let parsed = ExtendedHandshake::parse(&raw).unwrap();
    assert_eq!(parsed.m.get("ut_metadata"), Some(&9));
    assert_eq!(parsed.reqq, Some(MAX_REQQ));
    assert_eq!(parsed.metadata_size, None);
    assert_eq!(parsed.version.as_deref(), Some("abc"));

    for bad in [
        &b""[..],
        b"i1e",
        b"d1:mi1ee",
        b"d1:mi256ee",
        b"d1:md11:ut_metadatai1ee",
        b"d13:metadata_sizei-1ee",
        b"d1:v2:\x01\x02e",
    ] {
        assert!(ExtendedHandshake::parse(bad).is_err(), "accepted {bad:?}");
    }
    let bad_local = ExtendedHandshake {
        m: [("bad".to_owned(), 256)].into_iter().collect(),
        metadata_size: None,
        reqq: Some(1),
        version: None,
    };
    assert_eq!(bad_local.encode().unwrap_err(), Error::Peer);
}

#[test]
fn ut_metadata_request_data_reject_and_bounds() {
    let metadata = vec![0xabu8; 40_000];
    let request = UtMetadataMessage::Request { piece: 2 };
    let encoded = request.encode().unwrap();
    assert_eq!(UtMetadataMessage::parse(&encoded).unwrap(), request);
    let reject = UtMetadataMessage::Reject { piece: 5 };
    assert_eq!(
        UtMetadataMessage::parse(&reject.encode().unwrap()).unwrap(),
        reject
    );
    let reply0 = UtMetadataMessage::reply(&metadata, 0).unwrap();
    let parsed = UtMetadataMessage::parse(&reply0).unwrap();
    let UtMetadataMessage::Data {
        piece,
        total_size,
        data,
    } = parsed
    else {
        panic!("expected data");
    };
    assert_eq!(piece, 0);
    assert_eq!(total_size, 40_000);
    assert_eq!(data, metadata[..REQUEST_BLOCK_SIZE]);
    let reply2 = UtMetadataMessage::reply(&metadata, 2).unwrap();
    let UtMetadataMessage::Data { piece, data, .. } = UtMetadataMessage::parse(&reply2).unwrap()
    else {
        panic!("expected data");
    };
    assert_eq!(piece, 2);
    assert_eq!(data, metadata[2 * REQUEST_BLOCK_SIZE..]);
    let beyond = UtMetadataMessage::reply(&metadata, 4).unwrap();
    assert_eq!(
        UtMetadataMessage::parse(&beyond).unwrap(),
        UtMetadataMessage::Reject { piece: 4 }
    );

    for bad in [
        b"d8:msg_typei9e5:piecei0ee".as_slice(),
        b"d8:msg_typei0e5:piecei-1ee",
        b"d1:ai1ee",
        b"d8:msg_typei0e5:piecei0eeX",
    ] {
        assert!(UtMetadataMessage::parse(bad).is_err(), "accepted {bad:?}");
    }
    let bad_local = UtMetadataMessage::Data {
        piece: 0,
        total_size: 10,
        data: vec![1; 4],
    };
    assert_eq!(bad_local.encode().unwrap_err(), Error::Peer);
    let trailing = UtMetadataMessage::Data {
        piece: 0,
        total_size: 4,
        data: vec![1, 2, 3, 4],
    }
    .encode()
    .unwrap();
    let mut truncated = trailing.clone();
    truncated.pop();
    assert!(UtMetadataMessage::parse(&truncated).is_err());
    assert_eq!(
        UtMetadataMessage::parse(&[trailing.as_slice(), b"x"].concat()).err(),
        Some(Error::Peer)
    );
}

#[test]
fn pex_and_dht_extension_codecs() {
    let peers = vec![[1u8; 32], [2u8; 32], [1u8; 32], [3u8; 32]];
    let encoded = encode_i2p_pex(&peers).unwrap();
    assert_eq!(
        parse_i2p_pex(&encoded).unwrap(),
        vec![[1u8; 32], [2u8; 32], [3u8; 32]]
    );
    assert!(parse_i2p_pex(b"d5:added31:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaae").is_err());
    assert_eq!(parse_i2p_pex(b"de").unwrap(), Vec::<[u8; 32]>::new());
    assert!(encode_i2p_pex(&vec![[0u8; 32]; MAX_PEX_PEERS + 1]).is_err());
    let too_many = {
        let mut map = std::collections::BTreeMap::new();
        map.insert(
            b"added".to_vec(),
            ghosts_i2p_client::torrent::Bencode::Bytes(vec![0u8; 32 * (MAX_PEX_PEERS + 1)]),
        );
        ghosts_i2p_client::torrent::bencode_encode(&ghosts_i2p_client::torrent::Bencode::Dict(map))
            .unwrap()
    };
    assert_eq!(parse_i2p_pex(&too_many).unwrap_err(), Error::Limit);

    let ports = I2pDhtPorts {
        port: 6881,
        rport: Some(6882),
    };
    let encoded = encode_i2p_dht(ports).unwrap();
    assert_eq!(parse_i2p_dht(&encoded).unwrap(), ports);
    let one = I2pDhtPorts {
        port: 6890,
        rport: None,
    };
    assert_eq!(parse_i2p_dht(&encode_i2p_dht(one).unwrap()).unwrap(), one);
    assert_eq!(
        encode_i2p_dht(I2pDhtPorts {
            port: 0,
            rport: None
        })
        .unwrap_err(),
        Error::Peer
    );
    for bad in [
        b"de".as_slice(),
        b"d4:porti0ee",
        b"d4:porti70000ee",
        b"d4:porti6881e5:rporti0ee",
        b"d4:porti6881e5:rporti65536ee",
    ] {
        assert!(parse_i2p_dht(bad).is_err(), "accepted {bad:?}");
    }
}
