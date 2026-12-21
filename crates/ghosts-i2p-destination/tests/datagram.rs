use ghosts_i2p_core::{time::Timestamp, wire::DestinationHash};
use ghosts_i2p_destination::datagram::*;
use ghosts_i2p_protocol::identity::{KeyRole, PrivateKeys};

fn dest(keys: &PrivateKeys) -> DestinationHash {
    DestinationHash::from_bytes(*keys.identity().ident_hash().as_bytes())
}

#[test]
fn data_envelope_round_trip_and_limits() {
    let payload = vec![7u8; 1000];
    for protocol in [
        PROTOCOL_STREAMING,
        PROTOCOL_DATAGRAM,
        PROTOCOL_RAW,
        PROTOCOL_DATAGRAM2,
        PROTOCOL_DATAGRAM3,
    ] {
        let encoded = encode_data_message(1234, 4321, protocol, &payload).unwrap();
        let decoded = decode_data_message(&encoded, MAX_DATAGRAM_SIZE).unwrap();
        assert_eq!(decoded.from_port, 1234);
        assert_eq!(decoded.to_port, 4321);
        assert_eq!(decoded.protocol, protocol);
        assert_eq!(decoded.payload, payload);
    }
    let encoded = encode_data_message(1, 2, PROTOCOL_RAW, &[1, 2, 3]).unwrap();
    assert!(decode_data_message(&encoded[..encoded.len() - 1], 4096).is_err());
    assert!(decode_data_message(&encoded, 1).is_err());
    assert_eq!(
        encode_data_message(1, 2, 99, &[]).err(),
        Some(Error::UnsupportedProtocol)
    );
    assert_eq!(
        encode_data_message(1, 2, PROTOCOL_RAW, &vec![0; MAX_DATAGRAM_SIZE + 1]).err(),
        Some(Error::TooLarge)
    );
}

#[test]
fn raw_repliable_datagram2_and_datagram3_authentication() {
    let alice = PrivateKeys::generate(KeyRole::Destination).unwrap();
    let bob = PrivateKeys::generate(KeyRole::Destination).unwrap();
    let raw = decode_raw(b"abc").unwrap();
    assert_eq!(raw.payload, b"abc");
    let v1 = encode_datagram1(&alice, b"payload").unwrap();
    let parsed = decode_datagram1(&v1).unwrap();
    assert_eq!(parsed.sender, dest(&alice));
    assert_eq!(parsed.payload, b"payload");
    let mut bad = v1.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert_eq!(decode_datagram1(&bad).err(), Some(Error::Signature));
    let v2 = encode_datagram2(&alice, &dest(&bob), b"v2").unwrap();
    let parsed = decode_datagram2(&v2, &dest(&bob)).unwrap();
    assert_eq!(parsed.sender, dest(&alice));
    assert_eq!(parsed.payload, b"v2");
    assert_eq!(
        decode_datagram2(&v2, &dest(&alice)).err(),
        Some(Error::Signature)
    );
    let mut opts = v2.clone();
    // flags start after the 391-byte online identity.
    opts[391 + 1] |= 0x10;
    assert_eq!(
        decode_datagram2(&opts, &dest(&bob)).err(),
        Some(Error::Unsupported)
    );
    let v3 = encode_datagram3(&dest(&alice), b"v3").unwrap();
    let parsed = decode_datagram3(&v3, &dest(&alice)).unwrap();
    assert_eq!(parsed.payload, b"v3");
    assert_eq!(
        decode_datagram3(&v3, &dest(&bob)).err(),
        Some(Error::SenderMismatch)
    );
}

#[test]
fn bounded_session_table_idle_and_queue() {
    let mut sessions = DatagramSessions::new();
    let alice = DestinationHash::from_bytes([1; 32]);
    sessions
        .observe(alice, 2, Timestamp::from_millis(1000))
        .unwrap();
    assert_eq!(sessions.version(&alice), Some(2));
    for _ in 0..MAX_SEND_QUEUE {
        sessions.queue(&alice).unwrap();
    }
    assert_eq!(sessions.queue(&alice).err(), Some(Error::Capacity));
    assert!(sessions.dequeue(&alice));
    assert_eq!(sessions.queued(&alice), MAX_SEND_QUEUE - 1);
    sessions
        .observe(alice, 3, Timestamp::from_millis(1000 + 601_000))
        .unwrap();
    assert_eq!(
        sessions.expire(Timestamp::from_millis(1000 + 601_000 + 601_000)),
        1
    );
    assert!(sessions.is_empty());
    assert_eq!(
        sessions.observe(alice, 2, Timestamp::from_millis(1)).err(),
        Some(Error::Clock)
    );
}
