use ghosts_i2p_core::{
    time::{Monotonic, Timestamp},
    wire::{DestinationHash, MessageId, RouterHash, TunnelId},
};
use ghosts_i2p_destination::{
    garlic::{self, Clove, Delivery},
    ratchet::{self, Position},
    receipts::{Error, Receipt, SessionId, Tracker},
};
use ghosts_i2p_protocol::i2np::{Kind, Message};
const NOW: Timestamp = Timestamp::from_millis(100_000);
const T: Monotonic = Monotonic::from_micros(0);
const POS: Position = Position {
    tagset: 3,
    index: 8,
};
const IN: Position = Position {
    tagset: 5,
    index: 10,
};
const LITERAL: &[u8] = &[
    11, 0, 17, 0, 20, 1, 2, 3, 4, 0, 0, 0, 105, 0, 0, 0, 3, 97, 98, 99,
];
fn clove(delivery: Delivery, id: u32, ms: u64) -> Clove<'static> {
    Clove {
        delivery,
        message: Message::new(
            Kind::Data,
            MessageId::new(id),
            Timestamp::from_millis(ms),
            b"\0\0\0\x03abc",
        )
        .unwrap(),
    }
}
fn example() -> Clove<'static> {
    clove(Delivery::Local, 0x01020304, 105_999)
}
fn tracker() -> Tracker {
    Tracker::new(SessionId::MIN, 3, 5)
}
#[test]
fn all_addresses_and_compact_time() {
    let r = RouterHash::from_bytes([7; 32]);
    for (flags, dest) in [
        (0, Delivery::Local),
        (
            32,
            Delivery::Destination(DestinationHash::from_bytes([7; 32])),
        ),
        (64, Delivery::Router(r)),
        (
            96,
            Delivery::Tunnel {
                gateway: r,
                id: TunnelId::new(123),
            },
        ),
    ] {
        let encoded = garlic::encode_modern(&clove(dest, 0x01020304, 105_999), NOW).unwrap();
        let mut expected = vec![flags];
        if flags != 0 {
            expected.extend_from_slice(&[7; 32]);
        }
        if flags == 96 {
            expected.extend_from_slice(&123u32.to_be_bytes());
        }
        expected.extend_from_slice(&LITERAL[4..]);
        assert_eq!(encoded.as_slice(), expected);
        let decoded = garlic::modern(&encoded, NOW).unwrap();
        assert!(decoded.delivery == dest);
        assert_eq!(decoded.message.expires().millis(), 105_000);
    }
}
#[test]
fn reject_lost_expiry_bad_route_and_duplicate_id() {
    assert_eq!(
        garlic::encode_modern(&clove(Delivery::Local, 9, 100_999), NOW).err(),
        Some(garlic::Error::Time)
    );
    for dest in [
        Delivery::Router(RouterHash::from_bytes([0; 32])),
        Delivery::Tunnel {
            gateway: RouterHash::from_bytes([1; 32]),
            id: TunnelId::new(0),
        },
    ] {
        assert_eq!(
            garlic::encode_modern(&clove(dest, 9, 102_000), NOW).err(),
            Some(garlic::Error::Address)
        );
    }
    let mut tx = tracker();
    assert_eq!(
        tx.prepare(&[example(), example()], None, 128, NOW, T).err(),
        Some(Error::Invalid)
    );
}
#[test]
fn transactional_request_and_response_share_budget() {
    let mut tx = tracker();
    tx.receive(SessionId::MIN, IN, &[9, 0, 1, 0], NOW, T)
        .unwrap();
    let request = [9, 0, 1, 0];
    let reply = [8, 0, 4, 0, 5, 0, 10];
    assert_eq!(
        tx.prepare(&[example()], Some(POS), 23, NOW, T).err(),
        Some(Error::Capacity)
    );
    for limit in [24, 30] {
        let batch = tx.prepare(&[example()], Some(POS), limit, NOW, T).unwrap();
        assert_eq!(batch.bytes(), [&request[..], LITERAL].concat());
    }
    let batch = tx.prepare(&[example()], Some(POS), 31, NOW, T).unwrap();
    assert_eq!(batch.bytes(), [&request[..], LITERAL, &reply].concat());
    let decoded = ratchet::parse(batch.bytes(), NOW).unwrap();
    assert!(decoded.ack_requested && decoded.acknowledgements == [IN]);
    batch.commit();
    assert!(tx.prepare_acks(7, T).unwrap().is_none());
    assert_eq!(
        tx.prepare(&[], Some(POS), 4, NOW, T).err(),
        Some(Error::Reused)
    );
    let got = tx
        .receive(
            SessionId::MIN,
            Position { index: 11, ..IN },
            &[8, 0, 4, 0, 3, 0, 8],
            NOW,
            T,
        )
        .unwrap();
    assert!(got.confirmed == [Receipt::Ack(POS)]);
}
#[test]
fn block_limit_defers_optional_acks() {
    let mut tx = tracker();
    tx.receive(SessionId::MIN, IN, &[9, 0, 1, 0], NOW, T)
        .unwrap();
    let cloves: Vec<_> = (0..256)
        .map(|i| clove(Delivery::Local, i, 102_000))
        .collect();
    assert_eq!(
        tx.prepare(&cloves, Some(POS), usize::MAX, NOW, T).err(),
        Some(Error::Capacity)
    );
    let batch = tx.prepare(&cloves, None, usize::MAX, NOW, T).unwrap();
    assert_eq!(
        ratchet::parse(batch.bytes(), NOW).unwrap().cloves.len(),
        256
    );
    batch.commit();
    assert!(tx.prepare_acks(7, T).unwrap().is_some());
}
