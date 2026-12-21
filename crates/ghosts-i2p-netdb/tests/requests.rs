use ghosts_i2p_core::{
    time::Monotonic,
    wire::{Hash32, RouterHash},
};
use ghosts_i2p_netdb::{requests::*, store::Key};
use ghosts_i2p_protocol::i2np::SearchReply;
const KEY: Key = Key::Router(Hash32::filled(5));
fn p(i: u8) -> RouterHash {
    RouterHash::from_bytes([i; 32])
}
fn t(ms: u64) -> Monotonic {
    Monotonic::from_micros(ms * 1000)
}
fn send(q: &mut Requests, ticket: Ticket, ms: u64) -> Attempt {
    let Step::Send(a) = q.step(ticket, t(ms)).unwrap() else {
        panic!()
    };
    a
}

#[test]
fn dedup_deadline_attempt_limit_and_no_duplicate_peer() {
    let mut q = Requests::new(p(1), 1).unwrap();
    let id = q
        .start(
            KEY,
            &[p(0), p(1), p(2), p(2), p(3), p(4), p(5), p(6), p(7)],
            t(0),
        )
        .unwrap();
    assert_eq!(q.start(KEY, &[], t(0)), Ok(id));
    assert_eq!(
        q.start(Key::LeaseSet(Hash32::filled(5)), &[], t(0)),
        Err(Error::Capacity)
    );
    for i in 0..5 {
        let now = i * 1200;
        let a = send(&mut q, id, now);
        assert_eq!(a.peer(), p(i as u8 + 2));
        assert_eq!(a.number(), i as u8 + 1);
        assert_eq!(q.step(id, t(now + 1199)), Ok(Step::Waiting));
    }
    assert_eq!(q.step(id, t(6000)), Ok(Step::Exhausted));
    assert_eq!(q.step(id, t(6000)), Err(Error::Unknown));
}

#[test]
fn correlated_filtered_search_replies_do_not_loop() {
    let mut q = Requests::new(p(1), 2).unwrap();
    let id = q.start(KEY, &[p(2)], t(0)).unwrap();
    let a = send(&mut q, id, 0);
    let mut reply = SearchReply {
        key: Hash32::filled(5),
        from: p(2),
        routers: vec![p(1), p(2), p(3), p(4), p(4)],
    };
    assert_eq!(
        q.search_reply(a, p(3), &reply, t(1), |_| true),
        Err(Error::WrongReply)
    );
    reply.key = Hash32::filled(6);
    assert_eq!(
        q.search_reply(a, p(2), &reply, t(2), |_| true),
        Err(Error::WrongReply)
    );
    reply.key = Hash32::filled(5);
    q.search_reply(a, p(2), &reply, t(3), |peer| peer != p(3))
        .unwrap();
    assert_eq!(
        q.search_reply(a, p(2), &reply, t(3), |_| true),
        Err(Error::StaleAttempt)
    );
    let next = send(&mut q, id, 3);
    assert_eq!(next.peer(), p(4));
    q.failed(next, t(4)).unwrap();
    assert_eq!(q.step(id, t(4)), Ok(Step::Exhausted));
}

#[test]
fn timeout_generation_cancellation_and_shutdown() {
    let mut q = Requests::new(p(1), 2).unwrap();
    let old = q.start(KEY, &[p(2)], t(0)).unwrap();
    let attempt = send(&mut q, old, 0);
    assert_eq!(q.failed(attempt, t(1200)), Err(Error::StaleAttempt));
    assert_eq!(q.start(KEY, &[], t(9499)), Ok(old));
    assert_eq!(q.expire(t(9500)).unwrap(), [old]);
    let fresh = q.start(KEY, &[p(2)], t(9500)).unwrap();
    assert_ne!(fresh, old);
    assert_eq!(q.cancel(old), Err(Error::Unknown));
    assert_eq!(q.step(fresh, t(9499)), Err(Error::Clock));
    assert_eq!(q.shutdown(), [fresh]);
    assert!(q.shutdown().is_empty());
    assert_eq!(q.start(KEY, &[], t(9501)), Err(Error::Closed));
}

#[test]
fn tunneled_queries_are_single_use_and_exclude_only_previous_attempts() {
    use ghosts_i2p_core::wire::TunnelId;
    let mut q = Requests::new(p(1), 2).unwrap();
    let ticket = q.start(KEY, &[p(2), p(3)], t(0)).unwrap();
    let a = send(&mut q, ticket, 0);
    let tid = TunnelId::new(9);
    for gateway in [p(0), p(1), p(2)] {
        assert_eq!(
            q.router_query(a, gateway, tid, t(0)).err(),
            Some(Error::InvalidRoute)
        );
    }
    let query = q.router_query(a, p(4), tid, t(0)).unwrap();
    assert!(query.excluded.is_empty());
    assert_eq!(
        q.router_query(a, p(4), tid, t(0)).err(),
        Some(Error::StaleAttempt)
    );
    let b = send(&mut q, ticket, 1200);
    let query = q.router_query(b, p(4), tid, t(1200)).unwrap();
    assert_eq!(query.excluded, vec![p(2)]);
    let ticket = q
        .start(Key::LeaseSet(Hash32::filled(8)), &[p(2)], t(1200))
        .unwrap();
    let a = send(&mut q, ticket, 1200);
    assert_eq!(
        q.router_query(a, p(4), tid, t(1200)).err(),
        Some(Error::InvalidRoute)
    );
}

#[test]
fn direct_exploratory_query_uses_exploratory_kind_and_stays_single_use() {
    use ghosts_i2p_protocol::i2np::LookupKind;
    let mut q = Requests::new(p(1), 2).unwrap();
    let ticket = q.start(KEY, &[p(2)], t(0)).unwrap();
    let attempt = send(&mut q, ticket, 0);
    let query = q.direct_exploratory_query(attempt, t(0)).unwrap();
    assert_eq!(query.kind, LookupKind::Exploratory);
    assert_eq!(query.key, Hash32::filled(5));
    assert_eq!(query.from, p(1));
    assert_eq!(
        q.direct_exploratory_query(attempt, t(0)).err(),
        Some(Error::StaleAttempt)
    );
    let lease = q
        .start(Key::LeaseSet(Hash32::filled(8)), &[p(2)], t(0))
        .unwrap();
    let attempt = send(&mut q, lease, 0);
    assert_eq!(
        q.direct_exploratory_query(attempt, t(0)).err(),
        Some(Error::InvalidRoute)
    );
}
