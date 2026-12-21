use ghosts_i2p_core::{
    compression::gzip_stored,
    time::Timestamp,
    wire::{Hash32, MessageId, RouterHash, TunnelId},
};
use ghosts_i2p_protocol::{
    i2np::*,
    identity::{KeyRole, PrivateKeys},
    router_info::{Options, RouterInfo, build_unpublished},
};
use std::time::Duration;

const NOW: Timestamp = Timestamp::from_millis(1000);
const EXP: Timestamp = Timestamp::from_millis(2500);
const ID: MessageId = MessageId::new(0x01020304);
// SHA-256 over 00 00 00 03 61 62 63 begins d0 4b 72 a6 (sha256sum).
const FULL: &[u8] = b"\x14\x01\x02\x03\x04\0\0\0\0\0\0\x09\xc4\0\x07\xd0\0\0\0\x03abc";
fn decode(kind: Kind, bytes: &[u8]) -> Result<Payload<'_>, Error> {
    Message::new(kind, ID, EXP, bytes)?.decode(NOW)
}

#[test]
fn independent_full_transport_and_short_headers() {
    let msg = Message::parse(Format::Full, FULL).unwrap();
    assert_eq!(msg.id(), ID);
    assert_eq!(msg.kind(), Kind::Data);
    assert_eq!(msg.expires(), EXP);
    assert_eq!(msg.payload(), length_frame(b"abc").unwrap());
    assert_eq!(msg.encode(Format::Full).unwrap(), FULL);
    let transport: &[u8] = b"\x14\x01\x02\x03\x04\0\0\0\x02\0\0\0\x03abc";
    let short: &[u8] = b"\x14\0\0\0\x02\0\0\0\x03abc";
    for (format, bytes, header) in [
        (Format::Transport, transport, 9),
        (Format::Short(ID), short, 5),
    ] {
        assert_eq!(msg.encode(format).unwrap(), bytes);
        let compact = Message::parse(format, bytes).unwrap();
        assert_eq!(compact.expires().millis(), 2000);
        assert_eq!(compact.id(), ID);
        assert!(matches!(compact.decode(NOW), Ok(Payload::Data(b"abc"))));
        for end in 0..header {
            assert!(Message::parse(format, &bytes[..end]).is_err());
        }
    }
}

#[test]
fn corrupt_header_payload_and_boundaries() {
    for end in 0..FULL.len() {
        assert!(Message::parse(Format::Full, &FULL[..end]).is_err());
    }
    for (index, expected) in [
        (0, Error::UnknownType(255)),
        (14, Error::Length),
        (15, Error::Checksum),
        (22, Error::Checksum),
    ] {
        let mut bytes = FULL.to_vec();
        bytes[index] = 255;
        assert_eq!(Message::parse(Format::Full, &bytes).err(), Some(expected));
    }
    let max = vec![0; MAX_PAYLOAD];
    let bytes = Message::new(Kind::Data, ID, EXP, &max)
        .unwrap()
        .encode(Format::Full)
        .unwrap();
    assert_eq!(bytes.len(), MAX_MESSAGE);
    Message::parse(Format::Full, &bytes).unwrap();
    assert_eq!(
        Message::parse(Format::Transport, &bytes).err(),
        Some(Error::Oversized)
    );
    assert_eq!(
        Message::new(Kind::Data, ID, EXP, &bytes).err(),
        Some(Error::Oversized)
    );
    let far = Message::new(Kind::Data, ID, Timestamp::from_millis(u64::MAX), &[]).unwrap();
    assert_eq!(
        far.encode(Format::Transport).err(),
        Some(Error::TimestampRange)
    );
    assert_eq!(far.decode(NOW).err(), Some(Error::Future));
}

#[test]
fn dispatch_expiry_and_disabled_kinds() {
    let msg = Message::parse(Format::Full, FULL).unwrap();
    // The reference accepts a message until 60 s past its expiration.
    assert_eq!(msg.decode(Timestamp::from_millis(62_500)).err(), None);
    assert_eq!(
        msg.decode(Timestamp::from_millis(62_501)).err(),
        Some(Error::Expired)
    );
    for (expiry, result) in [(181000, None), (181001, Some(Error::Future))] {
        let msg = Message::new(
            Kind::Data,
            ID,
            Timestamp::from_millis(expiry),
            msg.payload(),
        )
        .unwrap();
        assert_eq!(msg.decode(NOW).err(), result);
    }
    for n in [21, 22, 23, 24, 25, 26, 231] {
        assert_eq!(
            decode(Kind::try_from(n).unwrap(), &[]).err(),
            Some(Error::UnsupportedPayload)
        );
    }
}

#[test]
fn delivery_data_and_garlic_require_exact_sizes() {
    let bytes = delivery_status(MessageId::new(1), Timestamp::from_millis(2));
    assert_eq!(bytes, [0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2]);
    let Payload::DeliveryStatus { id, timestamp } = decode(Kind::DeliveryStatus, &bytes).unwrap()
    else {
        panic!()
    };
    assert_eq!(id.value(), 1);
    assert_eq!(timestamp.millis(), 2);
    let data = b"\0\0\0\x03abc";
    assert!(matches!(
        decode(Kind::Garlic, data),
        Ok(Payload::Garlic(b"abc"))
    ));
    for (kind, body) in [
        (Kind::DeliveryStatus, bytes.as_slice()),
        (Kind::Data, data),
        (Kind::Garlic, data),
    ] {
        for end in 0..body.len() {
            assert!(decode(kind, &body[..end]).is_err());
        }
        let mut long = body.to_vec();
        long.push(0);
        assert_eq!(decode(kind, &long).err(), Some(Error::Length));
    }
}

#[test]
fn tunnel_blocks_and_single_layer_gateway() {
    let mut block = [0; 1028];
    block[3] = 1;
    assert!(matches!(
        decode(Kind::TunnelData, &block),
        Ok(Payload::TunnelData { .. })
    ));
    assert!(decode(Kind::TunnelData, &block[..1027]).is_err());
    let msg = Message::parse(Format::Full, FULL).unwrap();
    let gateway = tunnel_gateway(TunnelId::new(7), &msg).unwrap();
    assert_eq!(&gateway[..6], &[0, 0, 0, 7, 0, 23]);
    assert_eq!(&gateway[6..], FULL);
    let Payload::TunnelGateway { inner, tunnel } = decode(Kind::TunnelGateway, &gateway).unwrap()
    else {
        panic!()
    };
    assert_eq!(tunnel.value(), 7);
    assert!(matches!(inner.decode(NOW), Ok(Payload::Data(b"abc"))));
    let mut bad = gateway.clone();
    bad[6] = 19;
    assert_eq!(
        decode(Kind::TunnelGateway, &bad).err(),
        Some(Error::NestedGateway)
    );
    bad[3] = 0;
    assert_eq!(
        decode(Kind::TunnelGateway, &bad).err(),
        Some(Error::InvalidTunnel)
    );
    let expired = Message::new(Kind::Data, ID, Timestamp::from_millis(0), msg.payload()).unwrap();
    let gateway = tunnel_gateway(TunnelId::new(1), &expired).unwrap();
    assert_eq!(
        Message::new(Kind::TunnelGateway, ID, EXP, &gateway)
            .unwrap()
            .decode(Timestamp::from_millis(62_000))
            .err(),
        Some(Error::Expired)
    );
}

#[test]
fn search_reply_layout_and_count_limit() {
    let reply = SearchReply {
        key: Hash32::filled(1),
        routers: vec![RouterHash::from_bytes([2; 32])],
        from: RouterHash::from_bytes([3; 32]),
    };
    let bytes = reply.encode().unwrap();
    assert_eq!(bytes, [&[1; 32][..], &[1], &[2; 32], &[3; 32]].concat());
    let Payload::SearchReply(parsed) = decode(Kind::DatabaseSearchReply, &bytes).unwrap() else {
        panic!()
    };
    assert_eq!(parsed.routers, reply.routers);
    assert_eq!(parsed.from, reply.from);
    let too_many = SearchReply {
        routers: vec![reply.from; 256],
        ..reply
    };
    assert_eq!(too_many.encode(), Err(Error::InvalidCount));
}

#[test]
fn lookup_tunnel_tag_lengths_and_flags() {
    for (flag, width) in [(0x15, 8), (7, 32)] {
        let mut b = vec![1; 64];
        b.extend_from_slice(&[flag, 0, 0, 0, 1, 0, 1]);
        b.extend_from_slice(&[2; 32]);
        b.extend_from_slice(&[3; 32]);
        b.push(2);
        b.resize(b.len() + width * 2, 4);
        let Payload::Lookup(lookup) = decode(Kind::DatabaseLookup, &b).unwrap() else {
            panic!()
        };
        assert_eq!(lookup.kind, LookupKind::LeaseSet);
        assert_eq!(lookup.excluded.len(), 1);
        match lookup.encryption.unwrap() {
            ReplyEncryption::Legacy { tags, .. } => assert_eq!(tags, &[[4; 32]; 2]),
            ReplyEncryption::Ecies { tags, .. } => assert_eq!(tags, &[[4; 8]; 2]),
        }
        for end in 0..b.len() {
            assert!(decode(Kind::DatabaseLookup, &b[..end]).is_err());
        }
        for invalid in [0x10, 0x13, 0x20] {
            b[64] = invalid;
            assert_eq!(
                decode(Kind::DatabaseLookup, &b).err(),
                Some(Error::InvalidFlags)
            );
        }
    }
    let mut b = vec![0; 64];
    b.extend_from_slice(&[8, 2, 1]);
    assert_eq!(
        decode(Kind::DatabaseLookup, &b).err(),
        Some(Error::InvalidCount)
    );
}

fn store(key: &Hash32, record: &[u8]) -> Vec<u8> {
    let mut b = key.as_bytes().to_vec();
    b.extend_from_slice(&[0, 0, 0, 0, 1, 0, 0, 0, 0]);
    b.extend_from_slice(&[7; 32]);
    let compressed = gzip_stored(record);
    b.extend_from_slice(&(compressed.len() as u16).to_be_bytes());
    b.extend_from_slice(&compressed);
    b
}

#[test]
fn compressed_store_binds_key_and_bounds_expansion() {
    let keys = PrivateKeys::generate(KeyRole::Router).unwrap();
    let raw = build_unpublished(&keys, NOW, 2, &Options::new()).unwrap();
    let mut b = store(keys.identity().ident_hash(), &raw);
    let Payload::Store(parsed) = decode(Kind::DatabaseStore, &b).unwrap() else {
        panic!()
    };
    assert!(parsed.reply.unwrap().tunnel.is_none());
    let StoreRecord::Router(bytes) = parsed.record else {
        panic!()
    };
    RouterInfo::parse(&bytes)
        .unwrap()
        .verify_envelope(2, NOW, Duration::ZERO, Duration::ZERO)
        .unwrap();
    b[0] ^= 1;
    assert_eq!(
        decode(Kind::DatabaseStore, &b).err(),
        Some(Error::StoreKeyMismatch)
    );
    *b.last_mut().unwrap() ^= 1;
    assert_eq!(
        decode(Kind::DatabaseStore, &b).err(),
        Some(Error::Compression)
    );
    let large = store(keys.identity().ident_hash(), &[0; 3073]);
    assert_eq!(
        decode(Kind::DatabaseStore, &large).err(),
        Some(Error::Compression)
    );
}

#[test]
fn full_prefix_preserves_suffix_without_weakening_exact_parse() {
    let joined = [FULL, FULL, &[7, 8]].concat();
    let (first, rest) = Message::parse_full_prefix(&joined).unwrap();
    assert_eq!(first.id(), ID);
    let (second, tail) = Message::parse_full_prefix(rest).unwrap();
    assert_eq!(second.expires(), EXP);
    assert_eq!(tail, [7, 8]);
    assert_eq!(
        Message::parse(Format::Full, &joined).err(),
        Some(Error::Length)
    );
    for n in 0..FULL.len() {
        assert_eq!(
            Message::parse_full_prefix(&FULL[..n]).err(),
            Some(Error::Truncated)
        );
    }
    let mut bad = joined;
    bad[15] ^= 1;
    assert_eq!(
        Message::parse_full_prefix(&bad).err(),
        Some(Error::Checksum)
    );
    bad[13..15].copy_from_slice(&u16::MAX.to_be_bytes());
    assert_eq!(
        Message::parse_full_prefix(&bad).err(),
        Some(Error::Oversized)
    );
}

#[test]
fn time_gate_matches_reference_inclusive_boundaries() {
    let expires = Timestamp::from_millis(300_000);
    for (now, expected) in [
        (0, TimeStatus::Future),
        (119_999, TimeStatus::Future),
        (120_000, TimeStatus::Valid),
        (300_000, TimeStatus::Valid),
        (360_000, TimeStatus::Valid),
        (360_001, TimeStatus::Expired),
    ] {
        assert_eq!(
            time_status(expires, Timestamp::from_millis(now as u64)),
            expected,
            "now {now}"
        );
    }
    let max = Timestamp::from_millis(u64::MAX);
    assert_eq!(time_status(max, max), TimeStatus::Valid);
    assert_eq!(
        time_status(max, Timestamp::from_millis(0)),
        TimeStatus::Future
    );
}
