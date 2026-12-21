use ghosts_i2p_client::{address_book::AddressBook, i2cp::*};
use ghosts_i2p_core::encoding::{Limits, base64_encode};
use ghosts_i2p_protocol::identity::{KeyRole, PrivateKeys};

fn mapping(pairs: &[(&str, &str)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (key, value) in pairs {
        out.push(key.len() as u8);
        out.extend_from_slice(key.as_bytes());
        out.push(b'=');
        out.push(value.len() as u8);
        out.extend_from_slice(value.as_bytes());
        out.push(b';');
    }
    out
}

fn b64_destination(keys: &PrivateKeys) -> String {
    let bytes = keys.identity().to_bytes();
    let mut out = vec![0u8; 1024];
    let n = base64_encode(
        &bytes,
        &mut out,
        Limits {
            input: bytes.len(),
            output: 1024,
        },
    )
    .unwrap();
    out.truncate(n);
    String::from_utf8(out).unwrap()
}

fn signed_session(keys: &PrivateKeys, date: u64, options: &[u8]) -> Vec<u8> {
    let mut payload = keys.identity().to_bytes();
    payload.extend_from_slice(&(options.len() as u16).to_be_bytes());
    payload.extend_from_slice(options);
    payload.extend_from_slice(&date.to_be_bytes());
    let sig = keys.sign(&payload);
    payload.extend_from_slice(&sig);
    payload
}
fn decode_frame(bytes: &[u8]) -> (u8, Vec<u8>) {
    assert!(bytes.len() >= 5);
    let len = u32::from_be_bytes(bytes[..4].try_into().unwrap()) as usize;
    assert_eq!(bytes.len(), 5 + len);
    (bytes[4], bytes[5..].to_vec())
}

#[test]
fn i2cp_framing_getdate_create_message_reconfigure_destroy() {
    let mut server = I2cpServer::new();
    let alice = PrivateKeys::generate(KeyRole::Destination).unwrap();
    let bob = PrivateKeys::generate(KeyRole::Destination).unwrap();
    // Protocol byte + two frames split arbitrarily across feeds.
    let mut wire = vec![PROTOCOL_BYTE];
    wire.extend_from_slice(&encode_frame(GET_DATE, &[]).unwrap());
    let mut framer = Framer::new();
    assert_eq!(framer.feed(&wire[..1]).unwrap().len(), 0);
    assert_eq!(framer.feed(&wire[1..wire.len() - 2]).unwrap().len(), 0);
    let frames = framer.feed(&wire[wire.len() - 2..]).unwrap();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].0, GET_DATE);
    let responses = server.handle(GET_DATE, &[], 1234).unwrap();
    let (kind, payload) = decode_frame(&responses[0]);
    assert_eq!(kind, SET_DATE);
    assert_eq!(u64::from_be_bytes(payload[..8].try_into().unwrap()), 1234);
    assert_eq!(payload[8] as usize + 9, payload.len());

    let create = signed_session(&alice, 1000, b"");
    let responses = server.handle(CREATE_SESSION, &create, 1000).unwrap();
    let (kind, payload) = decode_frame(&responses[0]);
    assert_eq!(kind, SESSION_STATUS);
    assert_eq!(payload.len(), 3);
    let session_id = u16::from_be_bytes([payload[0], payload[1]]);
    assert_ne!(session_id, 0);
    assert_eq!(payload[2], STATUS_CREATED);
    assert_eq!(server.session_count(), 1);
    // Duplicate destination refused.
    let responses = server.handle(CREATE_SESSION, &create, 1001).unwrap();
    assert_eq!(decode_frame(&responses[0]).1[2], STATUS_REFUSED);

    // Send message: sessionID + destination identity + len + body + nonce.
    let mut send = session_id.to_be_bytes().to_vec();
    send.extend_from_slice(&bob.identity().to_bytes());
    send.extend_from_slice(&4u32.to_be_bytes());
    send.extend_from_slice(b"data");
    send.extend_from_slice(&42u32.to_be_bytes());
    let responses = server.handle(SEND_MESSAGE, &send, 1002).unwrap();
    let (kind, status) = decode_frame(&responses[0]);
    assert_eq!(kind, MESSAGE_STATUS);
    assert_eq!(status.len(), 15);
    assert_eq!(status[6], MSG_ACCEPTED);
    assert_eq!(u32::from_be_bytes(status[11..15].try_into().unwrap()), 42);
    assert_eq!(server.outgoing().len(), 1);
    assert_eq!(server.outgoing()[0].payload, b"data");
    // Not ready session reports no local tunnels and queues nothing new.
    assert!(server.set_ready(session_id, false));
    let responses = server.handle(SEND_MESSAGE, &send, 1003).unwrap();
    assert_eq!(decode_frame(&responses[0]).1[6], MSG_NO_LOCAL_TUNNELS);
    assert_eq!(server.outgoing().len(), 1);

    // Reconfigure signed options with matching session ID.
    let reconfig_body = signed_session(&alice, 1004, &mapping(&[("i2p.streaming.profile", "2")]));
    let mut reconfig = session_id.to_be_bytes().to_vec();
    reconfig.extend_from_slice(&reconfig_body);
    let responses = server.handle(RECONFIGURE_SESSION, &reconfig, 1004).unwrap();
    assert_eq!(decode_frame(&responses[0]).1[2], STATUS_UPDATED);
    // Destroy session.
    let responses = server
        .handle(DESTROY_SESSION, &session_id.to_be_bytes(), 1005)
        .unwrap();
    assert_eq!(decode_frame(&responses[0]).1[2], STATUS_DESTROYED);
    assert_eq!(server.session_count(), 0);
    assert!(matches!(
        server.handle(SEND_MESSAGE, &send, 1006),
        Err(Error::UnknownSession)
    ));
    // Bad protocol byte and oversized frame fail closed.
    let mut bad = Framer::new();
    assert_eq!(bad.feed(&[0x99]).err(), Some(Error::Protocol));
    let mut bad = Framer::new();
    assert_eq!(
        bad.feed(&[PROTOCOL_BYTE, 0xff, 0xff, 0xff, 0xff, 1]).err(),
        Some(Error::TooLarge)
    );
}

#[test]
fn bandwidth_limits_frame_reports_configured_inbound_and_outbound_kbps() {
    let mut server = I2cpServer::new();
    let responses = server.handle(GET_BANDWIDTH_LIMITS, &[], 1).unwrap();
    let (kind, payload) = decode_frame(&responses[0]);
    assert_eq!(kind, BANDWIDTH_LIMITS);
    assert_eq!(payload.len(), 64);
    assert_eq!(&payload[..8], &[0; 8]);
    assert!(payload[8..].iter().all(|byte| *byte == 0));
    server.set_bandwidth_limits(128, 256);
    let responses = server.handle(GET_BANDWIDTH_LIMITS, &[], 2).unwrap();
    let (kind, payload) = decode_frame(&responses[0]);
    assert_eq!(kind, BANDWIDTH_LIMITS);
    assert_eq!(&payload[..4], &128u32.to_be_bytes());
    assert_eq!(&payload[4..8], &256u32.to_be_bytes());
    let mut configured = I2cpServer::with_bandwidth_limits(1024, 2048);
    let responses = configured.handle(GET_BANDWIDTH_LIMITS, &[], 3).unwrap();
    let (kind, payload) = decode_frame(&responses[0]);
    assert_eq!(kind, BANDWIDTH_LIMITS);
    assert_eq!(&payload[..4], &1024u32.to_be_bytes());
    assert_eq!(&payload[4..8], &2048u32.to_be_bytes());
}

#[test]
fn incoming_message_payload_frame_and_limits() {
    let mut server = I2cpServer::new();
    let keys = PrivateKeys::generate(KeyRole::Destination).unwrap();
    let create = signed_session(&keys, 1000, b"");
    let out = server.handle(CREATE_SESSION, &create, 1000).unwrap();
    let session = u16::from_be_bytes([out[0][5], out[0][6]]);
    assert!(matches!(
        server.incoming(1, 1, b"x"),
        Err(Error::UnknownSession)
    ));
    let frame = server.incoming(session, 0x11223344, b"inbound").unwrap();
    let (kind, payload) = decode_frame(&frame);
    assert_eq!(kind, MESSAGE_PAYLOAD);
    assert_eq!(&payload[..2], &session.to_be_bytes());
    assert_eq!(&payload[2..6], &0x11223344u32.to_be_bytes());
    assert_eq!(&payload[6..10], &7u32.to_be_bytes());
    assert_eq!(&payload[10..], b"inbound");
    assert_eq!(
        server.incoming(session, 1, &vec![0; MAX_MESSAGE]),
        Err(Error::TooLarge)
    );
}

#[test]
fn i2cp_mapping_option_matrix_lookup_and_expires() {
    let mut server = I2cpServer::new();
    let alice = PrivateKeys::generate(KeyRole::Destination).unwrap();
    let bob = PrivateKeys::generate(KeyRole::Destination).unwrap();
    let options = mapping(&[
        ("inbound.length", "3"),
        ("outbound.length", "2"),
        ("inbound.quantity", "4"),
        ("outbound.quantity", "3"),
        ("i2p.streaming.profile", "2"),
        ("i2cp.leaseSetType", "5"),
        ("i2cp.leaseSetEncType", "4,0"),
        ("i2cp.messageReliability", "none"),
        ("unknown.option", "ignored"),
    ]);
    let create = signed_session(&alice, 1000, &options);
    let parsed = I2cpServer::parse_signed_options(&create).unwrap();
    assert!(parsed.destination_options_present);
    assert_eq!(parsed.destination.lease_set_type, 5);
    assert_eq!(parsed.message_reliability, MessageReliability::None);
    assert_eq!(parsed.lease_set_enc_type.as_deref(), Some("4,0"));
    let responses = server.handle(CREATE_SESSION, &create, 1000).unwrap();
    let (kind, payload) = decode_frame(&responses[0]);
    assert_eq!(kind, SESSION_STATUS);
    assert_eq!(payload[2], STATUS_CREATED);
    let sid = u16::from_be_bytes([payload[0], payload[1]]);
    assert_eq!(server.session_options(sid), Some(&parsed));

    // Reliability none queues the message but emits no status frame.
    let mut send = sid.to_be_bytes().to_vec();
    send.extend_from_slice(&bob.identity().to_bytes());
    send.extend_from_slice(&3u32.to_be_bytes());
    send.extend_from_slice(b"abc");
    send.extend_from_slice(&99u32.to_be_bytes());
    let responses = server.handle(SEND_MESSAGE, &send, 1001).unwrap();
    assert!(responses.is_empty());
    assert_eq!(server.outgoing().len(), 1);
    // SendMessageExpires strips the 8-byte flags/expiration trailer.
    let mut expires = send.clone();
    expires.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1]);
    let responses = server.handle(SEND_MESSAGE_EXPIRES, &expires, 1002).unwrap();
    assert!(responses.is_empty());
    assert_eq!(server.outgoing().len(), 2);

    // Known invalid option values fail CreateSession and ReconfigureSession.
    let bad = signed_session(&bob, 1003, &mapping(&[("i2p.streaming.profile", "9")]));
    let responses = server.handle(CREATE_SESSION, &bad, 1003).unwrap();
    assert_eq!(decode_frame(&responses[0]).1[2], STATUS_INVALID);
    let invalid = mapping(&[("i2cp.closeIdleTime", "86400001")]);
    assert_eq!(
        validate_session_options(&parse_mapping(&invalid).unwrap()).err(),
        Some(Error::Options)
    );
    let reconfigure = signed_session(&alice, 1004, &invalid);
    let mut body = sid.to_be_bytes().to_vec();
    body.extend_from_slice(&reconfigure);
    let responses = server.handle(RECONFIGURE_SESSION, &body, 1004).unwrap();
    assert_eq!(decode_frame(&responses[0]).1[2], STATUS_INVALID);
    assert_eq!(
        server.session_options(sid).unwrap().message_reliability,
        MessageReliability::None
    );

    // Standard Mapping malformed/duplicate input is rejected explicitly.
    assert_eq!(parse_mapping(b"\x03key\x03val").err(), Some(Error::Options));
    assert_eq!(
        parse_mapping(&mapping(&[("a", "b"), ("a", "c")])).err(),
        Some(Error::Options)
    );

    // Host lookup with address book + known identity, and DestLookup fallback.
    let mut book = AddressBook::new();
    book.insert_local("alice.i2p", &b64_destination(&alice))
        .unwrap();
    server.set_address_book(book);
    server.register_identity(alice.identity());
    let mut lookup = sid.to_be_bytes().to_vec();
    lookup.extend_from_slice(&7u32.to_be_bytes());
    lookup.extend_from_slice(&5000u32.to_be_bytes());
    lookup.push(1);
    lookup.push(b"alice.i2p".len() as u8);
    lookup.extend_from_slice(b"alice.i2p");
    let responses = server.handle(HOST_LOOKUP, &lookup, 1005).unwrap();
    let (kind, payload) = decode_frame(&responses[0]);
    assert_eq!(kind, HOST_REPLY);
    assert_eq!(&payload[..2], &sid.to_be_bytes());
    assert_eq!(&payload[2..6], &7u32.to_be_bytes());
    assert_eq!(payload[6], 0);
    assert_eq!(&payload[7..], &alice.identity().to_bytes());
    // Unknown name yields result code 1 (not found) without an identity.
    let mut missing = lookup.clone();
    missing.truncate(11);
    missing.push(7);
    missing.extend_from_slice(b"missing");
    let responses = server.handle(HOST_LOOKUP, &missing, 1006).unwrap();
    let (_, payload) = decode_frame(&responses[0]);
    assert_eq!(payload[6], 1);
    assert_eq!(payload.len(), 7);
    // DestLookup returns known identity or 32-byte hash fallback.
    let responses = server
        .handle(DEST_LOOKUP, alice.identity().ident_hash().as_bytes(), 1007)
        .unwrap();
    let (kind, payload) = decode_frame(&responses[0]);
    assert_eq!(kind, DEST_REPLY);
    assert_eq!(payload, alice.identity().to_bytes());
    let responses = server.handle(DEST_LOOKUP, &[5; 32], 1008).unwrap();
    let (_, payload) = decode_frame(&responses[0]);
    assert_eq!(payload, vec![5; 32]);
}
