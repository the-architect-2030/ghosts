use ghosts_core::{
    time::{Monotonic, Timestamp},
    wire::{MessageId, RouterHash},
};
use ghosts_netdb::{
    profiles::{Error, Event, Profiles, Status},
    publication::{Error as AckError, Publication},
    selection::{Candidate, select},
};
use ghosts_protocol::i2np::{Kind, Message, delivery_status};
use std::{net::IpAddr, time::Duration};
fn p(v: u8) -> RouterHash {
    RouterHash::from_bytes([v; 32])
}
fn t(s: u64) -> Monotonic {
    Monotonic::from_micros(s * 1_000_000)
}
#[test]
fn explicit_decline_unreachable_and_clock_boundaries() {
    let mut history = Profiles::new(1).unwrap();
    assert_eq!(history.status(p(1), t(0)), Ok(Status::Unknown));
    history.observe(p(1), Event::Declined, t(0)).unwrap();
    assert_eq!(history.status(p(1), t(329)), Ok(Status::Declined));
    assert_eq!(history.status(p(1), t(330)), Ok(Status::Eligible));
    history.observe(p(1), Event::Unreachable, t(330)).unwrap();
    assert_eq!(history.status(p(1), t(809)), Ok(Status::Unreachable));
    assert_eq!(history.status(p(1), t(810)), Ok(Status::Eligible));
    assert_eq!(
        history.observe(p(2), Event::Connected, t(810)),
        Err(Error::Capacity)
    );
    assert_eq!(
        history.observe(p(1), Event::Connected, t(809)),
        Err(Error::Clock)
    );
    history.observe(p(1), Event::Duplicate, t(810)).unwrap();
    history.observe(p(1), Event::Connected, t(810)).unwrap();
    assert_eq!(history.status(p(1), t(811)), Ok(Status::Duplicate));
    assert_eq!(history.clean(t(810 + 36 * 3600)).unwrap(), 1);
    history
        .observe(p(2), Event::Accepted, t(810 + 36 * 3600))
        .unwrap();
}

#[test]
fn fractional_timeouts_decay_without_invalid_hops() {
    let mut history = Profiles::new(2).unwrap();
    for hops in [0, 9, 255] {
        assert_eq!(
            history.observe(p(1), Event::NoReply { hops }, t(0)),
            Err(Error::InvalidObservation)
        );
    }
    for _ in 0..9 {
        history
            .observe(p(1), Event::NoReply { hops: 3 }, t(0))
            .unwrap();
    }
    assert_eq!(history.status(p(1), t(0)), Ok(Status::Eligible));
    history
        .observe(p(1), Event::NoReply { hops: 3 }, t(0))
        .unwrap();
    assert_eq!(history.status(p(1), t(0)), Ok(Status::Declined));
    for _ in 0..5 {
        history.observe(p(2), Event::Declined, t(0)).unwrap();
    }
    assert_eq!(history.status(p(2), t(331)), Ok(Status::LowParticipation));
    assert_eq!(history.status(p(2), t(3600)), Ok(Status::Eligible));
}

#[test]
fn random_selection_always_respects_exclusions_and_prefixes() {
    let mut history = Profiles::new(2).unwrap();
    history.observe(p(5), Event::Unreachable, t(0)).unwrap();
    let pool: Vec<_> = (1..=8)
        .map(|i| Candidate {
            peer: p(i),
            observed: IpAddr::from([192, 0, i / 2, i]),
        })
        .collect();
    for _ in 0..16 {
        let picked = select(&mut history, p(1), &pool, &[p(2)], 8, t(1)).unwrap();
        assert_eq!(picked.len(), 4);
        assert!(picked.contains(&p(3)) && picked.contains(&p(4)) && picked.contains(&p(8)));
        assert_ne!(picked.contains(&p(6)), picked.contains(&p(7)));
    }
    assert_eq!(
        select(&mut history, p(1), &pool, &[], 65, t(1)).err(),
        Some(Error::SelectionLimit)
    );
}

fn ack(q: &mut Publication, peer: u8, id: MessageId, second: u64) -> Result<(), AckError> {
    let wall = Timestamp::from_millis(123);
    let bytes = delivery_status(id, wall);
    let msg = Message::new(
        Kind::DeliveryStatus,
        MessageId::new(42),
        Timestamp::from_millis(124),
        &bytes,
    )
    .unwrap();
    q.acknowledge(p(peer), &msg, wall, t(second))
}
#[test]
fn ack_correlates_peer_and_token_and_cannot_be_replayed() {
    let mut q = Publication::new(p(1), Duration::from_secs(2)).unwrap();
    let token = q.begin(p(2), t(1)).unwrap();
    assert_ne!(token.value(), 0);
    assert_eq!(ack(&mut q, 3, token, 1), Err(AckError::Unexpected));
    assert_eq!(
        ack(&mut q, 2, MessageId::new(0), 1),
        Err(AckError::Unexpected)
    );
    assert_eq!(q.begin(p(3), t(2)), Err(AckError::Waiting));
    assert_eq!(ack(&mut q, 2, token, 3), Err(AckError::Expired));
    assert_eq!(q.begin(p(2), t(3)), Err(AckError::Peer));
    let retry = q.begin(p(3), t(3)).unwrap();
    assert_ne!(token, retry);
    assert_eq!(ack(&mut q, 3, token, 3), Err(AckError::Unexpected));
    assert_eq!(ack(&mut q, 3, retry, 3), Ok(()));
    assert_eq!(ack(&mut q, 3, retry, 3), Err(AckError::Closed));
}
#[test]
fn fifteen_missing_acknowledgements_terminate_retries() {
    let mut q = Publication::new(p(1), Duration::from_secs(1)).unwrap();
    for n in 0..15 {
        q.begin(p(n + 2), t(u64::from(n))).unwrap();
    }
    assert_eq!(q.begin(p(20), t(15)), Err(AckError::Limit));
    q.cancel();
    assert_eq!(q.begin(p(20), t(16)), Err(AckError::Closed));
}

#[test]
fn tunnel_selection_never_shortens_or_accepts_ambiguous_bindings() {
    use ghosts_core::{time::Monotonic, wire::RouterHash};
    use ghosts_netdb::{
        profiles::{Error, Profiles},
        selection::{Candidate, select_path},
    };
    let hash = |n| RouterHash::from_bytes([n; 32]);
    let mut p = Profiles::new(2).unwrap();
    let mut pick = |pool: &[Candidate]| {
        select_path(
            &mut p,
            hash(1),
            pool,
            &[hash(4)],
            2,
            Monotonic::from_micros(0),
        )
    };
    let c = |n| Candidate {
        peer: hash(n),
        observed: [192, 0, n, 1].into(),
    };
    let mut b = c(3);
    b.observed = "::ffff:192.0.2.2".parse().unwrap();
    assert_eq!(
        pick(&[c(1), c(2), b, c(4)]).err(),
        Some(Error::InsufficientPeers)
    );
    assert_eq!(
        pick(&[c(2), b, c(3)]).err(),
        Some(Error::InvalidObservation)
    );
    assert_eq!(pick(&[c(2), c(3)]).unwrap().len(), 2);
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "../../ghosts-core/tests/support/storage_fixture.rs"]
mod fixture;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn profiles_round_trip_ages_and_family_claims_are_not_trusted() {
    use ghosts_core::storage::{DataDir, RecordKey};
    let tmp = fixture::Fixture::new();
    let mut dir = DataDir::create(tmp.path(), "profiles").unwrap();
    let mut p = Profiles::new(2).unwrap();
    p.observe(p_t(1), Event::Unreachable, t(10)).unwrap();
    for _ in 0..5 {
        p.observe(p_t(2), Event::Declined, t(20)).unwrap();
    }
    p.observe(p_t(2), Event::Duplicate, t(20)).unwrap();
    p.save(&mut dir).unwrap();
    let mut loaded = Profiles::restore(&dir, 2, t(30)).unwrap();
    assert_eq!(loaded.status(p_t(1), t(30)), Ok(Status::Unreachable));
    assert_eq!(loaded.status(p_t(2), t(30)), Ok(Status::Duplicate));
    let _ = loaded.status(p_t(1), t(30));
    // Corrupt record or non-increasing peers fail closed.
    let name = RecordKey::new("peer-profiles").unwrap();
    let mut raw = dir.read_record(&name, 0x2301, 4096).unwrap();
    let last = raw.len() - 1;
    raw[last] |= 0x80;
    dir.write_record(&name, 0x2301, &raw, 4096).unwrap();
    assert_eq!(
        Profiles::restore(&dir, 2, t(30)).err(),
        Some(Error::Corrupt)
    );
    // Family claims are never accepted from RouterInfo; selection only uses
    // locally observed prefixes and cooldown state, so claims cannot bypass it.
    let pool: Vec<_> = (1..=4)
        .map(|n| Candidate {
            peer: p_t(n),
            observed: [192, 0, n, 1].into(),
        })
        .collect();
    let mut fresh = Profiles::new(4).unwrap();
    let picked = select(&mut fresh, p_t(9), &pool, &[], 4, t(1)).unwrap();
    assert_eq!(picked.len(), 4);
    let same_prefix: Vec<_> = (1..=4)
        .map(|n| Candidate {
            peer: p_t(n),
            observed: [192, 0, 2, n].into(),
        })
        .collect();
    assert_eq!(
        select(&mut fresh, p_t(9), &same_prefix, &[], 4, t(2))
            .unwrap()
            .len(),
        1
    );
    assert_eq!(loaded.clean(t(10 + 36 * 3600 + 30)).unwrap(), 2);
}
fn p_t(v: u8) -> RouterHash {
    RouterHash::from_bytes([v; 32])
}
