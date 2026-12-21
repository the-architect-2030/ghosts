use ghosts_i2p_core::{
    time::{Monotonic, Timestamp},
    wire::MessageId,
};
use ghosts_i2p_destination::{
    garlic,
    ratchet::{self, Position},
    receipts::*,
};
const WALL: Timestamp = Timestamp::from_millis(100_000);
fn t(ms: u64) -> Monotonic {
    Monotonic::from_micros(ms * 1000)
}
fn session() -> SessionId {
    SessionId::new(1).unwrap()
}
fn tracker() -> Tracker {
    Tracker::new(session(), 3, 5)
}
fn incoming(index: u16) -> Position {
    Position { tagset: 5, index }
}
fn ack(index: u16) -> Receipt {
    Receipt::Ack(Position { tagset: 3, index })
}
fn status(id: u32) -> Receipt {
    Receipt::Status(MessageId::new(id))
}
// ACK: send tagset 3, index 7. Local DeliveryStatus: compact outer
// message ID 9, expiration 105s, body token 7 and timestamp 100000ms.
const ACK: &[u8] = &[8, 0, 4, 0, 3, 0, 7];
const STATUS: &[u8] = &[
    11, 0, 22, 0, 10, 0, 0, 0, 9, 0, 0, 0, 105, 0, 0, 0, 7, 0, 0, 0, 0, 0, 1, 134, 160,
];

#[test]
fn session_and_direction_binding_precede_consumption() {
    let mut q = tracker();
    q.register(ack(7), t(0)).unwrap();
    let other = SessionId::new(2).unwrap();
    assert_eq!(
        q.receive(other, incoming(1), ACK, WALL, t(5000)).err(),
        Some(Error::Session)
    );
    assert_eq!(
        q.receive(
            session(),
            Position {
                tagset: 3,
                index: 1
            },
            ACK,
            WALL,
            t(1)
        )
        .err(),
        Some(Error::Payload(ratchet::Error::WrongTagset))
    );
    let wrong = [8, 0, 4, 0, 5, 0, 7];
    assert!(
        q.receive(session(), incoming(1), &wrong, WALL, t(2))
            .unwrap()
            .confirmed
            .is_empty()
    );
    let got = q.receive(session(), incoming(2), ACK, WALL, t(3)).unwrap();
    assert!(got.confirmed == [ack(7)]);
    assert_eq!(
        q.receive(session(), incoming(2), ACK, WALL, t(4)).err(),
        Some(Error::Payload(ratchet::Error::Duplicate))
    );
    assert!(
        q.receive(session(), incoming(3), ACK, WALL, t(5))
            .unwrap()
            .confirmed
            .is_empty()
    );
    assert_eq!(q.register(ack(7), t(6)), Err(Error::Reused));
}

#[test]
fn delivery_receipt_uses_body_token_and_local_delivery_only() {
    let mut q = tracker();
    for r in [ack(7), status(7), status(9)] {
        q.register(r, t(0)).unwrap();
    }
    let mut forwarded = vec![11, 0, 54, 64];
    forwarded.extend_from_slice(&[8; 32]);
    forwarded.extend_from_slice(&STATUS[4..]);
    assert!(
        q.receive(session(), incoming(0), &forwarded, WALL, t(1))
            .unwrap()
            .confirmed
            .is_empty()
    );
    assert!(
        q.receive(session(), incoming(1), STATUS, WALL, t(2))
            .unwrap()
            .confirmed
            == [status(7)]
    );
    assert!(
        q.receive(session(), incoming(2), STATUS, WALL, t(3))
            .unwrap()
            .confirmed
            .is_empty()
    );
    assert!(
        q.receive(session(), incoming(3), ACK, WALL, t(4))
            .unwrap()
            .confirmed
            == [ack(7)]
    );
    assert!(q.expire(t(4000)).unwrap() == [status(9)]);
}

#[test]
fn malformed_later_receipt_cannot_partially_confirm() {
    let mut q = tracker();
    q.register(ack(7), t(0)).unwrap();
    q.register(status(7), t(0)).unwrap();
    let valid = [ACK, STATUS].concat();
    let mut bad = valid.clone();
    bad.pop();
    bad[ACK.len() + 2] -= 1;
    assert!(matches!(
        q.receive(session(), incoming(0), &bad, WALL, t(1)),
        Err(Error::Status(_))
    ));
    assert_eq!(
        q.receive(session(), incoming(0), &valid, WALL, t(1)).err(),
        Some(Error::Payload(ratchet::Error::Duplicate))
    );
    let mut stale = valid.clone();
    stale[ACK.len() + 17..].fill(0);
    assert_eq!(
        q.receive(session(), incoming(1), &stale, WALL, t(2)).err(),
        Some(Error::Status(garlic::Error::Time))
    );
    let mut duplicate = STATUS.to_vec();
    duplicate[8] = 10;
    let repeated = [&valid[..], &duplicate].concat();
    assert_eq!(
        q.receive(session(), incoming(2), &repeated, WALL, t(3))
            .err(),
        Some(Error::Invalid)
    );
    assert!(
        q.receive(session(), incoming(3), &valid, WALL, t(4))
            .unwrap()
            .confirmed
            == [ack(7), status(7)]
    );
}

#[test]
fn timeout_boundary_and_mixed_ack_batches() {
    let mut q = tracker();
    q.register(ack(7), t(0)).unwrap();
    q.register(ack(8), t(1)).unwrap();
    let batch = [8, 0, 12, 0, 3, 0, 7, 0, 3, 0, 8, 0, 3, 0, 9];
    let got = q
        .receive(session(), incoming(0), &batch, WALL, t(4000))
        .unwrap();
    assert!(got.confirmed == [ack(8)]);
    assert_eq!(q.expire(t(3999)).err(), Some(Error::Time));
    assert!(q.expire(t(4000)).unwrap() == [ack(7)]);
    assert!(q.expire(t(4000)).unwrap().is_empty());
    assert_eq!(q.register(ack(7), t(4000)), Err(Error::Reused));
}

#[test]
fn bounds_cancellation_and_shutdown() {
    let mut q = tracker();
    assert_eq!(q.register(status(0), t(0)), Err(Error::Invalid));
    assert_eq!(q.register(ack(8192), t(0)), Err(Error::Invalid));
    for i in 0..256 {
        q.register(ack(i), t(0)).unwrap();
    }
    assert_eq!(q.register(ack(8191), t(0)), Err(Error::Capacity));
    assert!(q.cancel(ack(0)));
    assert_eq!(q.register(ack(0), t(0)), Err(Error::Reused));
    q.register(ack(8191), t(0)).unwrap();
    assert_eq!(q.expire(t(4000)).unwrap().len(), 256);
    for id in 1..=4096 {
        q.register(status(id), t(4000)).unwrap();
        assert!(q.cancel(status(id)));
    }
    assert_eq!(q.register(status(4097), t(4000)), Err(Error::Capacity));
    q.shutdown();
    assert_eq!(q.register(ack(500), t(4001)), Err(Error::Closed));
    assert_eq!(
        q.receive(session(), incoming(1), ACK, WALL, t(4001)).err(),
        Some(Error::Closed)
    );
}

const ASK: &[u8] = &[9, 0, 1, 0];

#[test]
fn response_handoff_keeps_uncommitted_pairs_and_preserves_order() {
    let mut q = tracker();
    for i in [257, 2, 11] {
        let received = q.receive(session(), incoming(i), ASK, WALL, t(0)).unwrap();
        assert_eq!(received.response, Response::Queued);
    }
    for budget in [0, 3, 6] {
        assert_eq!(q.prepare_acks(budget, t(0)).err(), Some(Error::Capacity));
    }
    {
        let batch = q.prepare_acks(10, t(1)).unwrap().unwrap();
        assert_eq!(batch.bytes(), [8, 0, 4, 0, 5, 1, 1]);
        // Simulate an outbound builder rejecting this batch.
    }
    let batch = q.prepare_acks(11, t(2)).unwrap().unwrap();
    assert_eq!(batch.bytes(), [8, 0, 8, 0, 5, 1, 1, 0, 5, 0, 2]);
    batch.commit();
    let tail = q.prepare_acks(7, t(3)).unwrap().unwrap();
    assert_eq!(tail.bytes(), [8, 0, 4, 0, 5, 0, 11]);
    tail.commit();
    assert!(q.prepare_acks(7, t(4)).unwrap().is_none());
}

#[test]
fn wrong_session_and_malformed_status_cannot_schedule_replies() {
    let mut q = tracker();
    let other = SessionId::new(2).unwrap();
    assert_eq!(
        q.receive(other, incoming(1), ASK, WALL, t(0)).err(),
        Some(Error::Session)
    );
    let mut malformed = [ASK, STATUS].concat();
    malformed.pop();
    malformed[ASK.len() + 2] -= 1;
    assert!(matches!(
        q.receive(session(), incoming(1), &malformed, WALL, t(0)),
        Err(Error::Status(_))
    ));
    assert_eq!(
        q.receive(session(), incoming(1), ASK, WALL, t(1)).err(),
        Some(Error::Payload(ratchet::Error::Duplicate))
    );
    assert_eq!(
        q.receive(session(), incoming(2), STATUS, WALL, t(1))
            .unwrap()
            .response,
        Response::NotRequested
    );
    assert!(q.prepare_acks(7, t(1)).unwrap().is_none());
}

#[test]
fn full_queue_preserves_existing_work_and_inbound_confirmations() {
    let mut q = tracker();
    for i in 0..256 {
        assert_eq!(
            q.receive(session(), incoming(i), ASK, WALL, t(0))
                .unwrap()
                .response,
            Response::Queued
        );
    }
    q.register(status(7), t(0)).unwrap();
    let bytes = [ASK, STATUS].concat();
    let result = q
        .receive(session(), incoming(256), &bytes, WALL, t(1))
        .unwrap();
    assert_eq!(result.response, Response::Full);
    assert!(result.confirmed == [status(7)]);
    let batch = q.prepare_acks(usize::MAX, t(1)).unwrap().unwrap();
    assert_eq!(batch.bytes().len(), 1027);
    let parsed = ratchet::parse(batch.bytes(), WALL).unwrap();
    assert!(
        parsed
            .acknowledgements
            .into_iter()
            .eq((0..256).map(incoming))
    );
    batch.commit();
    assert_eq!(
        q.receive(session(), incoming(256), ASK, WALL, t(2)).err(),
        Some(Error::Payload(ratchet::Error::Duplicate))
    );
    assert!(q.prepare_acks(7, t(2)).unwrap().is_none());
}

#[test]
fn cancellation_deadline_and_shutdown_do_not_revive_requests() {
    let mut q = tracker();
    for i in 0..3 {
        q.receive(session(), incoming(i), ASK, WALL, t(i.into()))
            .unwrap();
    }
    assert!(q.cancel_response(incoming(1)));
    assert!(!q.cancel_response(incoming(1)));
    assert_eq!(
        q.receive(session(), incoming(1), ASK, WALL, t(3)).err(),
        Some(Error::Payload(ratchet::Error::Duplicate))
    );
    assert_eq!(
        q.prepare_acks(11, t(3999)).unwrap().unwrap().bytes().len(),
        11
    );
    assert_eq!(
        q.prepare_acks(11, t(4000)).unwrap().unwrap().bytes(),
        [8, 0, 4, 0, 5, 0, 2]
    );
    assert_eq!(q.prepare_acks(11, t(3999)).err(), Some(Error::Time));
    assert!(q.prepare_acks(11, t(4002)).unwrap().is_none());
    q.receive(session(), incoming(4), ASK, WALL, t(4003))
        .unwrap();
    q.shutdown();
    assert!(!q.cancel_response(incoming(4)));
    assert_eq!(q.prepare_acks(7, t(4004)).err(), Some(Error::Closed));
}

#[test]
fn two_trackers_exchange_a_single_use_confirmation() {
    let mut sender = Tracker::new(session(), 5, 3);
    let mut receiver = tracker();
    let request = Receipt::Ack(incoming(77));
    sender.register(request, t(0)).unwrap();
    receiver
        .receive(session(), incoming(77), ASK, WALL, t(1))
        .unwrap();
    let batch = receiver.prepare_acks(7, t(2)).unwrap().unwrap();
    let result = sender
        .receive(
            session(),
            Position {
                tagset: 3,
                index: 9,
            },
            batch.bytes(),
            WALL,
            t(3),
        )
        .unwrap();
    assert!(result.confirmed == [request]);
    assert_eq!(result.response, Response::NotRequested);
    batch.commit();
    assert!(sender.prepare_acks(7, t(4)).unwrap().is_none());
    assert!(sender.expire(t(4000)).unwrap().is_empty());
}
