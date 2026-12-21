use ghosts_i2p_core::{
    time::{Monotonic, Timestamp},
    wire::MessageId,
};
use ghosts_i2p_protocol::i2np::{Format, Kind, Message, Payload, length_frame};
use ghosts_i2p_protocol::{
    identity::{KeyRole, PrivateKeys},
    router_info::{MAX_RECORD_LEN, Options, build_unpublished},
};
use ghosts_i2p_transport::ssu2::{blocks::*, fragments::*, packet::*, reliable::*};
use std::collections::BTreeSet;
use std::net::SocketAddr;
use zeroize::Zeroizing;
fn ep(n: u8) -> Endpoint {
    Endpoint {
        intro: [n; 32],
        connection: [n; 8],
    }
}
fn sides(first: u32) -> (Sender, Receiver) {
    let (s, _) = data_phase(
        Zeroizing::new([3; 32]),
        Role::Initiator,
        ep(1),
        ep(2),
        first,
    );
    let (_, r) = data_phase(Zeroizing::new([3; 32]), Role::Responder, ep(2), ep(1), 0);
    (s, r)
}
fn t(sec: u64) -> Monotonic {
    Monotonic::from_micros(sec * 1_000_000)
}
fn wall(sec: u64) -> Timestamp {
    Timestamp::from_millis(sec * 1000)
}

#[test]
fn header_and_authenticated_reordering() {
    let h = Header {
        connection: [9; 8],
        number: 0x01020304,
        immediate_ack: true,
    };
    assert_eq!(h.bytes(), [9, 9, 9, 9, 9, 9, 9, 9, 1, 2, 3, 4, 6, 1, 0, 0]);
    let (mut tx, mut rx) = sides(1);
    let a = tx.seal(&[1; 8], true).unwrap();
    let b = tx.seal(&[2; 64], false).unwrap();
    for end in 0..a.len() {
        assert_eq!(rx.open(&a[..end]).err(), Some(Error::Length));
    }
    for idx in 0..b.len() {
        let mut bad = b.clone();
        bad[idx] ^= 1;
        assert!(rx.open(&bad).is_err());
    }
    assert!(rx.acknowledged().is_empty());
    assert_eq!(rx.open(&b).unwrap().header.number, 2);
    let p = rx.open(&a).unwrap();
    assert_eq!(p.header.number, 1);
    assert!(p.header.immediate_ack);
    assert_eq!(&p.body[..], &[1; 8]);
    assert_eq!(rx.open(&a).err(), Some(Error::Replay));
    assert_eq!(encode_ack(rx.acknowledged()).unwrap(), [0, 0, 0, 2, 1]);
}

#[test]
fn packet_bounds_replay_window_and_exhaustion() {
    let (mut tx, mut rx) = sides(u32::MAX);
    for n in [0, 7, MAX_BODY + 1] {
        assert_eq!(tx.seal(&vec![1; n], false).err(), Some(Error::Length));
    }
    let last = tx.seal(&[0; MAX_BODY], false).unwrap();
    assert_eq!(last.len(), MAX_DATAGRAM);
    assert_eq!(rx.open(&last).unwrap().header.number, u32::MAX);
    assert_eq!(tx.seal(&[0; 8], false).err(), Some(Error::Exhausted));
    let (mut tx, mut rx) = sides(0);
    let old = tx.seal(&[0; 8], false).unwrap();
    for _ in 0..WINDOW {
        rx.open(&tx.seal(&[0; 8], false).unwrap()).unwrap();
    }
    assert_eq!(rx.acknowledged().len(), 512);
    assert_eq!(rx.open(&old).err(), Some(Error::Replay));
}

#[test]
fn literal_ack_runs_gaps_and_counter_edges() {
    let fixture = [0, 0, 0, 10, 2, 2, 2, 1, 1];
    let seq = BTreeSet::from([10, 9, 8, 5, 4, 2]);
    assert_eq!(parse_ack(&fixture).unwrap(), seq);
    assert_eq!(encode_ack(&seq).unwrap(), fixture);
    for numbers in [
        (0..512).collect(),
        BTreeSet::from([0, 511]),
        BTreeSet::from([u32::MAX, u32::MAX - 1]),
    ] {
        assert_eq!(parse_ack(&encode_ack(&numbers).unwrap()).unwrap(), numbers);
    }
    let sparse: BTreeSet<_> = (0..512).step_by(2).collect();
    let encoded = encode_ack(&sparse).unwrap();
    assert_eq!(encoded.len(), 69);
    assert!(parse_ack(&encoded).unwrap().is_subset(&sparse));
    for bad in [
        &[0, 0, 0, 0, 1][..],
        &[0, 0, 0, 1, 0, 1],
        &[0, 0, 0, 1, 0, 0, 0],
        &[0, 0, 0, 1, 0, 1, 1],
        &[0; 71],
    ] {
        assert_eq!(parse_ack(bad).err(), Some(Error::InvalidAck));
    }
}

#[test]
fn reordered_reassembly_duplicates_and_timeouts() {
    let data = length_frame(&[9; 3000]).unwrap();
    let msg = Message::new(Kind::Data, MessageId::new(123), wall(100), &data).unwrap();
    let parts = fragment(&msg, 1024).unwrap();
    assert_eq!(parts.len(), 3);
    assert_eq!(&parts[0][..8], &[4, 3, 253, 20, 0, 0, 0, 123]);
    assert_eq!(&parts[1][..8], &[5, 3, 253, 2, 0, 0, 0, 123]);
    assert_eq!(parts[2][3], 5);
    let mut r = Reassembly::new(2, 4096).unwrap();
    for i in [2, 2, 0] {
        let (k, b) = blocks(&parts[i]).unwrap()[0];
        assert!(r.push(k, b, t(0), wall(1)).unwrap().is_none());
    }
    let mut bad = parts[2].to_vec();
    *bad.last_mut().unwrap() ^= 1;
    assert_eq!(
        r.push(5, &bad[3..], t(1), wall(2)).err(),
        Some(Error::Conflict)
    );
    let merged = r.push(5, &parts[1][3..], t(1), wall(2)).unwrap().unwrap();
    assert_eq!(r.buffered_bytes(), 0);
    assert_eq!(merged.as_slice(), msg.encode(Format::Transport).unwrap());
    assert!(matches!(
        Message::parse(Format::Transport, &merged)
            .unwrap()
            .decode(wall(2)),
        Ok(Payload::Data(_))
    ));
    assert_eq!(
        r.push(4, &parts[0][3..], t(1), wall(2)).err(),
        Some(Error::Replay)
    );
    let mut r = Reassembly::new(1, 1024).unwrap();
    r.push(4, &parts[0][3..], t(0), wall(1)).unwrap();
    assert_eq!(
        r.push(5, &parts[1][3..], t(29), wall(30)).err(),
        Some(Error::Capacity)
    );
    r.clean(t(30)).unwrap();
    assert_eq!(r.buffered_bytes(), 0);
    assert_eq!(r.clean(t(29)), Err(Error::Clock));
}

#[test]
fn malformed_fragments_and_blocks() {
    let mut r = Reassembly::new(1, 1024).unwrap();
    for b in [&[0u8; 5][..], &[1, 0, 0, 0, 1, 2], &[128, 0, 0, 0, 1, 2]] {
        assert_eq!(r.push(5, b, t(0), wall(0)).err(), Some(Error::Fragment));
    }
    for b in [
        &[0u8; 1][..],
        &[4, 0],
        &[5, 0, 1],
        &[254, 0, 0, 1, 0, 0],
        &[12, 0, 1, 0],
    ] {
        assert!(blocks(b).is_err());
    }
    let big = [0; 1600];
    let msg = Message::new(Kind::Data, MessageId::new(1), wall(10), &big).unwrap();
    assert_eq!(fragment(&msg, 12).err(), Some(Error::Length));
    let parts = fragment(&msg, 1100).unwrap();
    // A message at its expiration is still valid for 60 seconds.
    let mut roomy = Reassembly::new(1, 4096).unwrap();
    assert!(roomy.push(4, &parts[0][3..], t(1), wall(10)).is_ok());
    assert_eq!(
        Reassembly::new(1, 4096)
            .unwrap()
            .push(4, &parts[0][3..], t(1), wall(71))
            .err(),
        Some(Error::Expired)
    );
}

use ghosts_i2p_transport::ssu2::recovery::Window;
#[test]
fn loss_recovery_renumbers_and_rejects_future_ack() {
    let (tx, mut rx) = sides(1);
    let mut w = Window::new(tx, 40).unwrap();
    assert_eq!(w.send(&[1; 41], t(0)), Err(Error::Length));
    for i in 1..=16 {
        let bytes = w.send(&[i; 40], t(0)).unwrap();
        if i != 1 {
            rx.open(&bytes).unwrap();
        }
    }
    assert_eq!(w.send(&[1; 40], t(0)), Err(Error::Capacity));
    let now = Monotonic::from_micros(50_000);
    assert_eq!(
        w.acknowledge(&[0, 0, 0, 17, 16], now),
        Err(Error::InvalidAck)
    );
    assert_eq!(w.outstanding(), 16);
    let ack = encode_ack(rx.acknowledged()).unwrap();
    assert_eq!(w.acknowledge(&ack, now), Ok(15));
    assert_eq!(w.acknowledge(&ack, now), Ok(0));
    assert_eq!(w.limit(), 31);
    assert_eq!(w.timeout_micros(), 100_000);
    assert!(w.retry(Monotonic::from_micros(99_999)).unwrap().is_none());
    let bytes = w.retry(Monotonic::from_micros(100_000)).unwrap().unwrap();
    let p = rx.open(&bytes).unwrap();
    assert_eq!(p.header.number, 17);
    assert_eq!(p.body.as_slice(), [1; 40]);
    assert_eq!(w.limit(), 16);
    assert_eq!(w.acknowledge(&[0, 0, 0, 1, 0], t(1)), Ok(0));
    assert_eq!(w.acknowledge(&[0, 0, 0, 17, 0], t(1)), Ok(1));
    assert_eq!(w.outstanding(), 0);
    assert_eq!(w.timeout_micros(), 100_000);
}
#[test]
fn retry_budget_clock_and_counter_exhaustion() {
    let (tx, mut rx) = sides(0);
    let mut w = Window::new(tx, 8).unwrap();
    w.send(&[0; 8], t(1)).unwrap();
    assert_eq!(w.retry(t(0)), Err(Error::Clock));
    for i in 1..=5 {
        let packet = w.retry(t(1 + 4 * i)).unwrap().unwrap();
        let p = rx.open(&packet).unwrap();
        assert_eq!(p.header.immediate_ack, i >= 3);
    }
    assert_eq!(w.retry(t(25)), Err(Error::Timeout));
    assert_eq!(w.outstanding(), 0);
    assert_eq!(w.retry(t(26)), Err(Error::Closed));
    let mut w = Window::new(sides(u32::MAX).0, 8).unwrap();
    w.send(&[0; 8], t(0)).unwrap();
    assert_eq!(w.retry(t(1)), Err(Error::Exhausted));
    assert_eq!(w.outstanding(), 0);
}

#[test]
fn typed_blocks_round_trip_and_strict_sizes() {
    assert_eq!(datetime(0x01020304), [0, 0, 4, 1, 2, 3, 4]);
    assert_eq!(
        parse_datetime(&datetime(0x01020304)[3..]).unwrap(),
        0x01020304
    );
    assert_eq!(parse_datetime(&[1, 2, 3]).err(), Some(Error::Length));
    assert_eq!(
        termination(0x0102030405060708, TerminationReason::ClockSkew),
        [6, 0, 9, 1, 2, 3, 4, 5, 6, 7, 8, 7]
    );
    let (packet, reason) = parse_termination(&[1, 2, 3, 4, 5, 6, 7, 8, 18]).unwrap();
    assert_eq!(packet, 0x0102030405060708);
    assert_eq!(reason, TerminationReason::BadToken);
    assert_eq!(TerminationReason::from_byte(200).as_byte(), 200);
    assert_eq!(parse_termination(&[0; 8]).err(), Some(Error::Length));

    let v4: SocketAddr = "192.0.2.1:12345".parse().unwrap();
    let v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
    assert_eq!(parse_address(&address(v4)[3..]).unwrap(), v4);
    assert_eq!(parse_address(&address(v6)[3..]).unwrap(), v6);
    assert_eq!(parse_address(&[0, 1, 2, 3, 4]).err(), Some(Error::Length));
    assert_eq!(parse_address(&[0; 17]).err(), Some(Error::Length));
    assert_eq!(parse_path(&path_challenge([7; 8])[3..]).unwrap(), [7; 8]);
    assert_eq!(parse_path(&[0; 7]).err(), Some(Error::Length));

    let mut body = datetime(1_700_000_000);
    body.extend_from_slice(&address(v4));
    body.extend_from_slice(&address(v6));
    body.extend_from_slice(&path_challenge([7; 8]));
    body.extend_from_slice(&path_response([8; 8]));
    body.extend_from_slice(&termination(9, TerminationReason::Timeout));
    body.extend_from_slice(&[77, 0, 2, 1, 2]);
    body.extend_from_slice(&padding(5).unwrap());
    let decoded = decode(&body).unwrap();
    assert_eq!(decoded.len(), 8);
    assert!(matches!(decoded[0], Block::DateTime(1_700_000_000)));
    assert_eq!(decoded[0].kind(), DATETIME);
    let Block::Address(first) = decoded[1] else {
        panic!("expected address")
    };
    assert_eq!(first, v4);
    let Block::Address(second) = decoded[2] else {
        panic!("expected address")
    };
    assert_eq!(second, v6);
    assert!(matches!(decoded[3], Block::PathChallenge(v) if v == [7; 8]));
    assert!(matches!(decoded[4], Block::PathResponse(v) if v == [8; 8]));
    let Block::Termination { packet, reason } = decoded[5] else {
        panic!("expected termination")
    };
    assert_eq!(packet, 9);
    assert_eq!(reason, TerminationReason::Timeout);
    let Block::Other(77, opaque) = decoded[6] else {
        panic!("expected opaque block")
    };
    assert_eq!(opaque, [1, 2]);
    assert!(matches!(decoded[7], Block::Padding(v) if v == [0; 5]));

    // Padding must be final and date/time/termination sizes are checked.
    let mut trailing = datetime(1);
    trailing.extend_from_slice(&padding(0).unwrap());
    trailing.extend_from_slice(&datetime(2));
    assert_eq!(decode(&trailing).err(), Some(Error::Length));
    assert_eq!(decode(&[0, 0, 3, 1, 2, 3]).err(), Some(Error::Length));
    assert!(padding(MAX_BODY).is_err());
}

#[test]
fn router_info_block_gzip_threshold_and_parsing() {
    let keys = PrivateKeys::generate(KeyRole::Router).unwrap();
    let record =
        build_unpublished(&keys, Timestamp::from_millis(1_000_000), 2, &Options::new()).unwrap();
    // The reference keeps the record raw only while record + 5 < capacity.
    let raw = router_info(&record, record.len() + 6).unwrap();
    assert_eq!(raw[0], ROUTER_INFO);
    assert_eq!(&raw[3..5], &[0, 1]);
    assert_eq!(
        u16::from_be_bytes([raw[1], raw[2]]) as usize,
        record.len() + 2
    );
    assert_eq!(&raw[5..], record.as_slice());
    let parsed = parse_router_info(&raw[3..]).unwrap();
    assert!(!parsed.flood_requested);
    assert_eq!(parsed.record, record);

    // At exactly record + 5 the strict comparison selects level-9 gzip.
    let compressed = router_info(&record, record.len() + 5).unwrap();
    assert_eq!(compressed[0], ROUTER_INFO);
    assert_eq!(&compressed[3..5], &[ROUTER_INFO_GZIP, 1]);
    assert!(compressed.len() <= record.len() + 5);
    assert_eq!(parse_router_info(&compressed[3..]).unwrap().record, record);

    let mut flood = compressed[3..].to_vec();
    flood[0] |= ROUTER_INFO_FLOOD;
    assert!(parse_router_info(&flood).unwrap().flood_requested);
    flood[0] |= 0x80;
    assert_eq!(parse_router_info(&flood).err(), Some(Error::Unsupported));

    let mut fragmented = compressed[3..].to_vec();
    fragmented[1] = 0;
    assert_eq!(
        parse_router_info(&fragmented).err(),
        Some(Error::Unsupported)
    );

    let mut corrupt = compressed[3..].to_vec();
    let last = corrupt.len() - 1;
    corrupt[last] ^= 1;
    assert!(parse_router_info(&corrupt).is_err());

    assert_eq!(router_info(&record, 4).err(), Some(Error::Length));
    let mut oversized = vec![0; MAX_RECORD_LEN + 1];
    oversized[0] = 0x14;
    assert_eq!(router_info(&oversized, 4096).err(), Some(Error::Length));
}

#[test]
fn relay_and_token_blocks_keep_reference_layout() {
    assert_eq!(relay_tag_request(), [15, 0, 0]);
    assert_eq!(relay_tag(0x11223344), [16, 0, 4, 0x11, 0x22, 0x33, 0x44]);
    assert_eq!(
        new_token(0x55667788, [9; 8]),
        [17, 0, 12, 0x55, 0x66, 0x77, 0x88, 9, 9, 9, 9, 9, 9, 9, 9]
    );
    let mut body = relay_tag_request();
    body.extend_from_slice(&relay_tag(42));
    body.extend_from_slice(&new_token(100, [3; 8]));
    body.extend_from_slice(&padding(0).unwrap());
    let decoded = decode(&body).unwrap();
    assert!(matches!(decoded[0], Block::RelayTagRequest));
    assert!(matches!(decoded[1], Block::RelayTag(42)));
    assert!(matches!(
        decoded[2],
        Block::NewToken { expires: 100, token } if token == [3; 8]
    ));
    assert_eq!(parse_relay_tag_request(&[1]).err(), Some(Error::Length));
    assert_eq!(parse_relay_tag(&[0, 1, 2]).err(), Some(Error::Length));
    assert_eq!(parse_new_token(&[0; 11]).err(), Some(Error::Length));
    assert_eq!(parse_new_token(&[0; 13]).err(), Some(Error::Length));
}
