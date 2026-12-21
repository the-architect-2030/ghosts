use ghosts_i2p_core::{
    compression::gunzip,
    time::Timestamp,
    wire::{Hash32, MessageId, RouterHash, TunnelId},
};
use ghosts_i2p_crypto::modern::x25519::X25519Private;
use ghosts_i2p_protocol::{
    i2np::{
        self, Kind, Lookup, LookupKind, Message, Payload, ReplyEncryption, StoreRecord, StoreReply,
    },
    identity::{KeyRole, PrivateKeys},
    lease_set::{Lease, LeaseSet, LeaseSetError, Publication, Verified, build_standard},
};
use std::time::Duration;

const NOW: Timestamp = Timestamp::from_millis(1_000_000);
fn lease(end: u64) -> Lease {
    Lease {
        gateway: RouterHash::from_bytes([3; 32]),
        tunnel: TunnelId::new(4),
        expires: Timestamp::from_millis(end),
    }
}

#[test]
fn end_to_end_standard_store_and_withdrawal() {
    let dest = PrivateKeys::generate(KeyRole::Destination).unwrap();
    let encryption = X25519Private::from_bytes(&[5; 32]);
    let output = build_standard(
        &dest,
        &encryption,
        NOW,
        Publication::Public,
        &[lease(1_720_000)],
    )
    .unwrap();
    assert_eq!(
        &output[391..406],
        &[0, 0, 3, 232, 2, 208, 0, 0, 0, 0, 1, 0, 4, 0, 32]
    );
    assert_eq!(&output[406..438], encryption.public_key().as_bytes());
    assert_eq!(output[438], 1);
    assert_eq!(&output[471..479], &[0, 0, 0, 4, 0, 0, 6, 184]);
    let reply = StoreReply {
        token: 5,
        tunnel: Some(TunnelId::new(6)),
        gateway: RouterHash::from_bytes([9; 32]),
    };
    let payload = i2np::database_store(3, &output, Some(&reply)).unwrap();
    assert_eq!(&payload[..32], dest.identity().ident_hash().as_bytes());
    assert_eq!(&payload[32..41], &[3, 0, 0, 0, 5, 0, 0, 0, 6]);
    assert_eq!(&payload[73..], &output);
    let msg = Message::new(
        Kind::DatabaseStore,
        MessageId::new(9),
        Timestamp::from_millis(1_001_000),
        &payload,
    )
    .unwrap();
    let Payload::Store(store) = msg.decode(NOW).unwrap() else {
        panic!()
    };
    let StoreRecord::Leases(ls) = store.record else {
        panic!()
    };
    assert!(matches!(
        ls.verify(NOW, Duration::ZERO),
        Ok(Verified::Active(_))
    ));
    let withdrawn = build_standard(&dest, &encryption, NOW, Publication::Public, &[]).unwrap();
    let ls = LeaseSet::parse(3, &withdrawn).unwrap();
    assert!(matches!(
        ls.verify(NOW, Duration::ZERO),
        Ok(Verified::Withdrawal)
    ));
}

#[test]
fn no_silent_truncation_role_change_or_unpublished_store() {
    let keys = PrivateKeys::generate(KeyRole::Destination).unwrap();
    let x = X25519Private::from_bytes(&[7; 32]);
    let build = |leases: &[Lease]| build_standard(&keys, &x, NOW, Publication::Unpublished, leases);
    let record = build(&[lease(1_001_000)]).unwrap();
    assert_eq!(
        i2np::database_store(3, &record, None).err(),
        Some(i2np::Error::InvalidFlags)
    );
    assert_eq!(
        build(&[lease(1_001_001)]).err(),
        Some(LeaseSetError::TimestampRange)
    );
    assert_eq!(
        build(&[lease(1_721_000)]).err(),
        Some(LeaseSetError::InvalidLifetime)
    );
    assert_eq!(
        build(&[lease(1_000_000)]).err(),
        Some(LeaseSetError::InvalidLifetime)
    );
    assert_eq!(
        build(&[lease(1_001_000), lease(1_002_000)]).err(),
        Some(LeaseSetError::DuplicateLease)
    );
    let router = PrivateKeys::generate(KeyRole::Router).unwrap();
    assert_eq!(
        build_standard(&router, &x, NOW, Publication::Public, &[]).err(),
        Some(LeaseSetError::WrongRole)
    );
    let beyond = Timestamp::from_millis((u64::from(u32::MAX) + 1) * 1000);
    assert_eq!(
        build_standard(&keys, &x, beyond, Publication::Public, &[]).err(),
        Some(LeaseSetError::TimestampRange)
    );
}

#[test]
fn wire_lookup_flags_lengths_and_tunnel_block() {
    let mut request = Lookup {
        key: Hash32::filled(1),
        from: RouterHash::from_bytes([2; 32]),
        kind: LookupKind::LeaseSet,
        tunnel: Some(TunnelId::new(42)),
        excluded: vec![RouterHash::from_bytes([4; 32])],
        encryption: Some(ReplyEncryption::Ecies {
            session: &[5; 32],
            tags: &[[6; 8]],
        }),
    };
    let raw = request.encode().unwrap();
    assert_eq!(&raw[64..71], &[0x15, 0, 0, 0, 42, 0, 1]);
    assert_eq!(&raw[71..103], &[4; 32]);
    assert_eq!(&raw[103..135], &[5; 32]);
    assert_eq!(&raw[135..], &[1, 6, 6, 6, 6, 6, 6, 6, 6]);
    request.tunnel = None;
    assert!(matches!(request.encode(), Err(i2np::Error::InvalidFlags)));
    request.encryption = None;
    request.excluded.resize(512, request.from);
    assert_eq!(request.encode().unwrap().len(), 67 + 512 * 32);
    request.excluded.push(request.from);
    assert!(matches!(request.encode(), Err(i2np::Error::InvalidCount)));
    let block = i2np::tunnel_data(TunnelId::new(42), &[12; 1024]).unwrap();
    assert_eq!(&block[..4], &[0, 0, 0, 42]);
    assert_eq!(&block[4..], &[12; 1024]);
    assert!(i2np::tunnel_data(TunnelId::new(0), &[0; 1024]).is_err());
}

/// Builds an unreachable RouterInfo whose signed record is exactly `target`
/// bytes, using filler properties.
fn padded_router_record(keys: &PrivateKeys, target: usize) -> Vec<u8> {
    use ghosts_i2p_protocol::router_info::{Options, build_unpublished};
    let names: Vec<String> = (0..8).map(|index| format!("filler{index}")).collect();
    let build = |values: &[String]| {
        let mut options = Options::new();
        for (name, value) in names.iter().zip(values) {
            options.insert(name.as_str(), value.as_str());
        }
        build_unpublished(keys, NOW, 2, &options).unwrap()
    };
    let empty = vec![String::new(); names.len()];
    let mut remaining = target
        .checked_sub(build(&empty).len())
        .expect("target shorter than the base record");
    let mut values = Vec::new();
    for _ in 0..names.len() {
        let take = remaining.min(255);
        values.push("x".repeat(take));
        remaining -= take;
    }
    assert_eq!(remaining, 0, "padding exceeds filler capacity");
    let record = build(&values);
    assert_eq!(record.len(), target);
    record
}

/// The reference sends RouterInfo bodies through stored gzip only while the
/// whole store fits one tunnel message (header + record <= 940); otherwise it
/// deflates. Both branches must remain decodable.
#[test]
fn router_store_uses_reference_packet_fit_rule() {
    let keys = PrivateKeys::generate(KeyRole::Router).unwrap();
    // Without a reply the store header is 39 bytes: key 32, type 1, token 4,
    // and the two-byte gzip length.
    let stored_record = padded_router_record(&keys, 940 - 39);
    let stored = i2np::database_store(0, &stored_record, None).unwrap();
    assert_eq!(stored[49] & 0x07, 0x01, "expected a stored DEFLATE block");
    assert_eq!(gunzip(&stored[39..], 4096).unwrap(), stored_record);
    let msg = Message::new(
        Kind::DatabaseStore,
        MessageId::new(1),
        Timestamp::from_millis(1_001_000),
        &stored,
    )
    .unwrap();
    let Payload::Store(parsed) = msg.decode(NOW).unwrap() else {
        panic!()
    };
    let StoreRecord::Router(bytes) = parsed.record else {
        panic!()
    };
    assert_eq!(bytes, stored_record.as_slice());

    let compressed_record = padded_router_record(&keys, 940 - 39 + 1);
    let compressed = i2np::database_store(0, &compressed_record, None).unwrap();
    assert_eq!(
        compressed[49] & 0x07,
        0b011,
        "expected a fixed-Huffman block"
    );
    assert!(compressed.len() < stored.len());
    assert_eq!(gunzip(&compressed[39..], 4096).unwrap(), compressed_record);
    let msg = Message::new(
        Kind::DatabaseStore,
        MessageId::new(2),
        Timestamp::from_millis(1_001_000),
        &compressed,
    )
    .unwrap();
    let Payload::Store(parsed) = msg.decode(NOW).unwrap() else {
        panic!()
    };
    let StoreRecord::Router(bytes) = parsed.record else {
        panic!()
    };
    assert_eq!(bytes, compressed_record.as_slice());
}

#[test]
fn router_store_gzip_length_and_reply_policy() {
    use ghosts_i2p_protocol::router_info::{Options, build_unpublished};
    let keys = PrivateKeys::generate(KeyRole::Router).unwrap();
    let raw = build_unpublished(&keys, NOW, 2, &Options::new()).unwrap();
    let payload = i2np::database_store(0, &raw, None).unwrap();
    assert_eq!(&payload[32..37], &[0; 5]);
    assert_eq!(
        usize::from(u16::from_be_bytes([payload[37], payload[38]])),
        payload.len() - 39
    );
    assert_eq!(&payload[39..41], &[31, 139]);
    let reply = StoreReply {
        token: 0,
        tunnel: None,
        gateway: RouterHash::from_bytes([1; 32]),
    };
    assert_eq!(
        i2np::database_store(0, &raw, Some(&reply)).err(),
        Some(i2np::Error::InvalidFlags)
    );
}
