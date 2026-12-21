use ghosts_i2p_client::torrent::{
    AnnounceEvent, Error, MAX_TRACKER_INTERVAL_SECS, MAX_TRACKER_PEERS,
};
use ghosts_i2p_client::torrent_datagram::*;

#[test]
fn datagram_tracker_requests_match_i2pd_layout() {
    let connect = encode_datagram_connect_request(0x1234_5678);
    assert_eq!(connect.len(), 16);
    assert_eq!(&connect[..8], &DATAGRAM_TRACKER_PROTOCOL_ID.to_be_bytes());
    assert_eq!(&connect[8..12], &0u32.to_be_bytes());
    assert_eq!(&connect[12..16], &0x1234_5678u32.to_be_bytes());

    let announce = encode_datagram_announce_request(
        0x0102_0304_0506_0708,
        0xdead_beef,
        [0x11; 20],
        [0x22; 20],
        10,
        20,
        30,
        AnnounceEvent::Started,
        25,
        6881,
    );
    assert_eq!(announce.len(), 98);
    assert_eq!(&announce[..8], &0x0102_0304_0506_0708u64.to_be_bytes());
    assert_eq!(&announce[8..12], &ACTION_ANNOUNCE.to_be_bytes());
    assert_eq!(&announce[12..16], &0xdead_beefu32.to_be_bytes());
    assert_eq!(&announce[16..36], &[0x11; 20]);
    assert_eq!(&announce[36..56], &[0x22; 20]);
    assert_eq!(&announce[56..64], &10u64.to_be_bytes());
    assert_eq!(&announce[64..72], &20u64.to_be_bytes());
    assert_eq!(&announce[72..80], &30u64.to_be_bytes());
    assert_eq!(&announce[80..84], &2u32.to_be_bytes());
    assert_eq!(&announce[84..92], &[0u8; 8]);
    assert_eq!(&announce[92..96], &25u32.to_be_bytes());
    assert_eq!(&announce[96..98], &6881u16.to_be_bytes());
    for (event, code) in [
        (AnnounceEvent::None, 0u32),
        (AnnounceEvent::Completed, 1),
        (AnnounceEvent::Started, 2),
        (AnnounceEvent::Stopped, 3),
    ] {
        let packet = encode_datagram_announce_request(0, 0, [0; 20], [0; 20], 0, 0, 0, event, 0, 0);
        assert_eq!(&packet[80..84], &code.to_be_bytes());
    }
}

#[test]
fn datagram_tracker_responses_and_bounds() {
    let mut connect = vec![0u8; 16];
    connect[..4].copy_from_slice(&ACTION_CONNECT.to_be_bytes());
    connect[4..8].copy_from_slice(&7u32.to_be_bytes());
    connect[8..16].copy_from_slice(&99u64.to_be_bytes());
    connect.extend_from_slice(&120u16.to_be_bytes());
    let parsed = parse_datagram_tracker_response(&connect).unwrap();
    assert_eq!(
        parsed,
        DatagramTrackerResponse::Connect {
            transaction_id: 7,
            connection_id: 99,
            lifetime_seconds: Some(120),
        }
    );
    assert_eq!(parsed.transaction_id(), 7);
    let no_lifetime = &connect[..16];
    assert_eq!(
        parse_datagram_tracker_response(no_lifetime).unwrap(),
        DatagramTrackerResponse::Connect {
            transaction_id: 7,
            connection_id: 99,
            lifetime_seconds: None,
        }
    );

    let mut announce = vec![0u8; 20];
    announce[..4].copy_from_slice(&ACTION_ANNOUNCE.to_be_bytes());
    announce[4..8].copy_from_slice(&5u32.to_be_bytes());
    announce[8..12].copy_from_slice(&300u32.to_be_bytes());
    announce[12..16].copy_from_slice(&4u32.to_be_bytes());
    announce[16..20].copy_from_slice(&2u32.to_be_bytes());
    announce.extend_from_slice(&[0x77; 32]);
    announce.extend_from_slice(&[0u8; 32]);
    announce.extend_from_slice(&[0x88; 32]);
    let parsed = parse_datagram_tracker_response(&announce).unwrap();
    let DatagramTrackerResponse::Announce {
        transaction_id,
        response,
    } = parsed
    else {
        panic!("expected announce response");
    };
    assert_eq!(transaction_id, 5);
    assert_eq!(response.interval_ms, 300_000);
    assert_eq!(response.complete, 2);
    assert_eq!(response.incomplete, 4);
    assert_eq!(response.peers, vec![[0x77; 32]]);
    assert!(response.ipv4_peers.is_empty());
    assert!(response.error.is_none());

    // Clamp tiny/huge intervals.
    let mut clamped = announce[..20].to_vec();
    clamped[8..12].copy_from_slice(&0u32.to_be_bytes());
    let DatagramTrackerResponse::Announce { response, .. } =
        parse_datagram_tracker_response(&clamped).unwrap()
    else {
        panic!("expected announce");
    };
    assert_eq!(response.interval_ms, 15_000);
    clamped[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
    let DatagramTrackerResponse::Announce { response, .. } =
        parse_datagram_tracker_response(&clamped).unwrap()
    else {
        panic!("expected announce");
    };
    assert_eq!(response.interval_ms, MAX_TRACKER_INTERVAL_SECS * 1000);

    let mut error = vec![0u8; 4];
    error[..4].copy_from_slice(&ACTION_ERROR.to_be_bytes());
    error.extend_from_slice(&9u32.to_be_bytes());
    error.extend_from_slice(b"tracker overloaded");
    assert_eq!(
        parse_datagram_tracker_response(&error).unwrap(),
        DatagramTrackerResponse::Error {
            transaction_id: 9,
            message: "tracker overloaded".to_owned(),
        }
    );

    for bad in [
        &b""[..],
        b"short",
        &[0u8; 7][..],
        &{
            let mut packet = vec![0u8; 8];
            packet[..4].copy_from_slice(&ACTION_CONNECT.to_be_bytes());
            packet
        }[..],
        &{
            let mut packet = vec![0u8; 8];
            packet[..4].copy_from_slice(&9u32.to_be_bytes());
            packet
        }[..],
    ] {
        assert_eq!(
            parse_datagram_tracker_response(bad).unwrap_err(),
            Error::Tracker,
            "accepted {bad:?}"
        );
    }
    let mut too_many = announce[..20].to_vec();
    too_many.extend(std::iter::repeat_n(0x55u8, 32 * (MAX_TRACKER_PEERS + 1)));
    assert_eq!(
        parse_datagram_tracker_response(&too_many).unwrap_err(),
        Error::Limit
    );
    assert_eq!(
        parse_datagram_tracker_response(&vec![0u8; MAX_DATAGRAM_TRACKER_PACKET + 1]).unwrap_err(),
        Error::Limit
    );
}
