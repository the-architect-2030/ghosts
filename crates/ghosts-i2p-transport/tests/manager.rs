use ghosts_i2p_core::{
    limits::{Budget, Quota, Resource},
    time::{Monotonic, Timestamp},
    wire::{MessageId, RouterHash},
};
use ghosts_i2p_protocol::i2np::{Format, Kind, Message};
use ghosts_i2p_transport::manager::*;
fn p(v: u8) -> RouterHash {
    RouterHash::from_bytes([v; 32])
}
fn t(us: u64) -> Monotonic {
    Monotonic::from_micros(us)
}
fn wall(s: u64) -> Timestamp {
    Timestamp::from_millis(s * 1000)
}
fn manager() -> (Manager, Budget) {
    let budget = Budget::root(Quota::new(56, 4, 0, 0, 0, 0), 2).unwrap();
    let policy = Policy {
        sessions: 2,
        queued_per_peer: 2,
        global_bytes_per_second: 28,
        peer_bytes_per_second: 14,
        burst: 28,
        allow_ntcp2: true,
        allow_ssu2: false,
    };
    (
        Manager::new(p(1), policy, budget.clone(), t(0)).unwrap(),
        budget,
    )
}
fn msg(n: u32) -> Message<'static> {
    Message::new(Kind::Data, MessageId::new(n), wall(10), &[0, 0, 0, 1, 42]).unwrap()
}
#[test]
fn deduplication_authentication_failure_and_generation() {
    let (mut m, b) = manager();
    assert_eq!(m.reserve(p(1), Mode::Ntcp2, t(0)), Err(Error::Peer));
    assert_eq!(
        m.reserve(p(2), Mode::Ssu2, t(0)),
        Err(Error::WrongTransport)
    );
    let a = m.reserve(p(2), Mode::Ntcp2, t(0)).unwrap();
    assert_eq!(m.reserve(p(2), Mode::Ntcp2, t(0)), Ok(a));
    m.enqueue(a, &msg(1), wall(0)).unwrap();
    assert!(m.next_frame(t(0), wall(0)).unwrap().is_none());
    assert_eq!(m.established(a, p(3), t(0)), Err(Error::WrongIdentity));
    assert_eq!(b.usage().unwrap(), Quota::ZERO);
    let next = m.reserve(p(2), Mode::Ntcp2, t(1)).unwrap();
    assert_ne!(next, a);
    assert_eq!(m.disconnect(a), Err(Error::Stale));
    assert_eq!(m.enqueue(a, &msg(2), wall(0)), Err(Error::Stale));
    m.established(next, p(2), t(1)).unwrap();
    assert_eq!(m.reserve(p(3), Mode::Ntcp2, t(0)), Err(Error::Clock));
}
#[test]
fn fair_delivery_global_refill_and_refundable_handoff() {
    let (mut m, b) = manager();
    let a = m.reserve(p(2), Mode::Ntcp2, t(0)).unwrap();
    let other = m.reserve(p(3), Mode::Ntcp2, t(0)).unwrap();
    assert_eq!(m.reserve(p(4), Mode::Ntcp2, t(0)), Err(Error::Capacity));
    for h in [a, other] {
        m.established(h, h.peer(), t(0)).unwrap();
        for i in [1, 2] {
            m.enqueue(h, &msg(i), wall(0)).unwrap();
        }
        assert_eq!(m.enqueue(h, &msg(3), wall(0)), Err(Error::Backpressure));
    }
    for (i, h) in [a, other].into_iter().enumerate() {
        let (actual, frame) = m.next_frame(t(0), wall(0)).unwrap().unwrap();
        assert_eq!(actual, h);
        assert_eq!(
            Message::parse(Format::Transport, frame.bytes())
                .unwrap()
                .id()
                .value(),
            1
        );
        assert_eq!(b.usage().unwrap().get(Resource::QueueSlots), 4 - i as u64);
    }
    assert!(m.next_frame(t(499999), wall(0)).unwrap().is_none());
    let (actual, f) = m.next_frame(t(500000), wall(0)).unwrap().unwrap();
    assert_eq!(actual, a);
    assert_eq!(f.expires(), wall(10));
    m.shutdown();
    assert_eq!(b.usage().unwrap().get(Resource::Memory), 14);
    drop(f);
    assert_eq!(b.usage().unwrap(), Quota::ZERO);
    assert_eq!(m.reserve(p(3), Mode::Ntcp2, t(600000)), Err(Error::Closed));
}

#[test]
fn expired_and_unrepresentable_frames_release_credits() {
    let (mut m, b) = manager();
    let h = m.reserve(p(2), Mode::Ntcp2, t(0)).unwrap();
    assert_eq!(m.enqueue(h, &msg(1), wall(71)), Err(Error::Expired));
    m.enqueue(h, &msg(2), wall(9)).unwrap();
    // A frame exactly at its expiration is still inside the 60 s grace.
    assert!(m.next_frame(t(1), wall(10)).unwrap().is_none());
    assert!(b.usage().unwrap() != Quota::ZERO);
    assert!(m.next_frame(t(1), wall(71)).unwrap().is_none());
    assert_eq!(b.usage().unwrap(), Quota::ZERO);
    let late = wall(u64::from(u32::MAX) + 1);
    let frame = Message::new(Kind::Data, MessageId::new(1), late, &[]).unwrap();
    assert_eq!(
        m.enqueue(h, &frame, wall(u64::from(u32::MAX))),
        Err(Error::Frame)
    );
    assert_eq!(b.usage().unwrap(), Quota::ZERO);
}

#[test]
fn duplicate_reservation_does_not_extend_authentication() {
    let (mut m, b) = manager();
    let h = m.reserve(p(2), Mode::Ntcp2, t(0)).unwrap();
    m.enqueue(h, &msg(1), wall(0)).unwrap();
    assert_eq!(m.reserve(p(2), Mode::Ntcp2, t(9_999_999)), Ok(h));
    assert_eq!(m.established(h, p(2), t(10_000_000)), Err(Error::Expired));
    assert_eq!(b.usage().unwrap(), Quota::ZERO);
    let next = m.reserve(p(2), Mode::Ntcp2, t(10_000_000)).unwrap();
    assert_ne!(h, next);
    m.established(next, p(2), t(10_000_000)).unwrap();
    let stale = m.reserve(p(3), Mode::Ntcp2, t(10_000_000)).unwrap();
    assert!(m.reserve(p(4), Mode::Ntcp2, t(20_000_000)).is_ok());
    assert_eq!(m.disconnect(stale), Err(Error::Stale));
    assert_eq!(m.disconnect(next), Ok(0));
}

#[test]
fn global_refill_preserves_large_frame_turn() {
    let (mut m, _) = manager();
    let a = m.reserve(p(2), Mode::Ntcp2, t(0)).unwrap();
    let b = m.reserve(p(3), Mode::Ntcp2, t(0)).unwrap();
    for h in [a, b] {
        m.established(h, h.peer(), t(0)).unwrap();
    }
    for id in [1, 2] {
        m.enqueue(a, &msg(id), wall(0)).unwrap();
    }
    let large = Message::new(Kind::Data, MessageId::new(3), wall(10), &[0; 19]).unwrap();
    m.enqueue(b, &large, wall(0)).unwrap();
    assert_eq!(m.next_frame(t(0), wall(0)).unwrap().unwrap().0, a);
    assert!(m.next_frame(t(0), wall(0)).unwrap().is_none());
    assert_eq!(m.next_frame(t(500_000), wall(0)).unwrap().unwrap().0, b);
    assert_eq!(m.next_frame(t(1_000_000), wall(1)).unwrap().unwrap().0, a);
}
