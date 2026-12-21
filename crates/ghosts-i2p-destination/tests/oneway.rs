use ghosts_i2p_core::{
    time::{Monotonic, Timestamp},
    wire::MessageId,
};
use ghosts_i2p_crypto::modern::x25519::{X25519Private, X25519Public};
use ghosts_i2p_destination::ratchet::oneway::*;
use ghosts_i2p_protocol::{
    i2np::{Kind, Message, Payload, ReplyEncryption, database_store},
    lease_set::{Publication, STANDARD, build_standard},
};
use zeroize::Zeroizing;
const WALL: Timestamp = Timestamp::from_millis(100_000);
fn t(n: u64) -> Monotonic {
    Monotonic::from_micros(n)
}
fn msg(kind: Kind, bytes: &[u8]) -> Message<'_> {
    Message::new(
        kind,
        MessageId::new(4),
        Timestamp::from_millis(205_000),
        bytes,
    )
    .unwrap()
}
fn outer(bytes: &[u8]) -> Message<'_> {
    msg(Kind::Garlic, bytes)
}
fn data() -> Message<'static> {
    msg(Kind::Data, b"\0\0\0\x03abc")
}
fn key() -> ReplyKey {
    ReplyKey::new(Zeroizing::new([8; 32]), [9; 8]).unwrap()
}
fn router() -> (X25519Public, RouterReceiver) {
    let private = X25519Private::from_bytes(&[7; 32]);
    (private.public_key(), RouterReceiver::new(private))
}
#[test]
fn single_use_reply_survives_corruption_but_not_replay() {
    let mut pending = key().expect(t(0), t(10)).unwrap();
    assert_eq!(key().seal(data(), WALL, 47), Err(Error::Length));
    let wire = key().seal(data(), WALL, 48).unwrap();
    assert_eq!(&wire[..12], &[0, 0, 0, 44, 9, 9, 9, 9, 9, 9, 9, 9]);
    for i in 0..wire.len() {
        let mut bad = wire.clone();
        bad[i] ^= 1;
        for input in [&bad[..], &wire[..i]] {
            assert!(
                pending
                    .open(&outer(input), WALL, t(1), |_| panic!())
                    .is_err()
            );
        }
    }
    pending
        .open(&outer(&wire), WALL, t(2), |m| {
            assert!(matches!(m.decode(WALL), Ok(Payload::Data(b"abc"))))
        })
        .unwrap();
    assert_eq!(
        pending.open(&outer(&wire), WALL, t(3), |_| panic!()),
        Err(Error::Replay)
    );
}
#[test]
fn deadline_and_rollback_are_strict() {
    assert!(key().expect(t(1), t(1)).is_err());
    assert!(ReplyKey::new(Zeroizing::new([0; 32]), [8; 8]).is_err());
    assert!(ReplyKey::new(Zeroizing::new([8; 32]), [0; 8]).is_err());
    let wire = key().seal(data(), WALL, 48).unwrap();
    let mut pending = key().expect(t(1), t(3)).unwrap();
    assert_eq!(pending.expire(t(2)), Ok(false));
    for n in [1, 3, 2] {
        assert_eq!(
            pending.open(&outer(&wire), WALL, t(n), |_| panic!()),
            Err(Error::Time)
        );
    }
    assert_eq!(pending.expire(t(4)), Ok(true));
}
#[test]
fn noise_n_authenticates_envelope_and_rejects_rewrapped_replay() {
    let (peer, mut rx) = router();
    assert_eq!(seal_router(&peer, data(), WALL, 78), Err(Error::Length));
    assert_eq!(
        seal_router(&X25519Public::from_bytes([0; 32]), data(), WALL, 79),
        Err(Error::Authentication)
    );
    let wire = seal_router(&peer, data(), WALL, 79).unwrap();
    assert_eq!(wire.len(), 79);
    let other = seal_router(&peer, data(), WALL, 79).unwrap();
    assert_ne!(&wire[4..36], &other[4..36]);
    for i in [0, 3, 4, 35, 36, 78] {
        let mut bad = wire.clone();
        bad[i] ^= 1;
        assert!(rx.open(&outer(&bad), WALL, |_| panic!()).is_err());
    }
    let mut wrong = RouterReceiver::new(X25519Private::from_bytes(&[11; 32]));
    assert_eq!(
        wrong.open(&outer(&wire), WALL, |_| panic!()),
        Err(Error::Authentication)
    );
    rx.open(&outer(&wire), WALL, |m| {
        assert_eq!(m.payload(), data().payload())
    })
    .unwrap();
    let rewrapped = Message::new(
        Kind::Garlic,
        MessageId::new(99),
        Timestamp::from_millis(200_000),
        &wire,
    )
    .unwrap();
    assert_eq!(rx.open(&rewrapped, WALL, |_| panic!()), Err(Error::Replay));
    rx.open(&outer(&other), WALL, |_| ()).unwrap();
}
#[test]
fn datetime_replay_boundary_is_inclusive() {
    let (peer, mut rx) = router();
    let wire = seal_router(&peer, data(), WALL, 79).unwrap();
    let edge = Timestamp::from_millis(160_999);
    rx.open(&outer(&wire), edge, |_| ()).unwrap();
    assert_eq!(
        rx.open(&outer(&wire), edge, |_| panic!()),
        Err(Error::Replay)
    );
    assert_eq!(
        rx.open(&outer(&wire), Timestamp::from_millis(161_000), |_| panic!()),
        Err(Error::Invalid)
    );
    assert_eq!(rx.open(&outer(&wire), WALL, |_| panic!()), Err(Error::Time));
}
#[test]
fn router_lookup_and_single_tag_search_reply() {
    let (peer, mut rx) = router();
    let mut request = vec![1; 32];
    request.extend_from_slice(&[2; 32]);
    request.extend_from_slice(&[0x19, 0, 0, 0, 3, 0, 0]);
    request.extend_from_slice(&[8; 32]);
    request.push(1);
    request.extend_from_slice(&[9; 8]);
    let wire = seal_router(&peer, msg(Kind::DatabaseLookup, &request), WALL, 1024).unwrap();
    let mut pending = key().expect(t(0), t(10)).unwrap();
    let reply = rx
        .open(&outer(&wire), WALL, |m| {
            let Payload::Lookup(lookup) = m.decode(WALL).unwrap() else {
                panic!()
            };
            let Some(ReplyEncryption::Ecies {
                session,
                tags: [tag],
            }) = lookup.encryption
            else {
                panic!()
            };
            let mut payload = lookup.key.as_bytes().to_vec();
            payload.push(0);
            payload.extend_from_slice(&[4; 32]);
            ReplyKey::new(Zeroizing::new(*session), *tag)
                .unwrap()
                .seal(msg(Kind::DatabaseSearchReply, &payload), WALL, 1024)
                .unwrap()
        })
        .unwrap();
    pending
        .open(&outer(&reply), WALL, t(5), |m| {
            let Payload::SearchReply(found) = m.decode(WALL).unwrap() else {
                panic!()
            };
            assert_eq!(found.key.as_bytes(), &[1; 32]);
            assert!(found.routers.is_empty());
        })
        .unwrap();
}

use ghosts_i2p_core::wire::{Hash32, RouterHash, TunnelId};
use ghosts_i2p_protocol::{
    i2np::{self, Lookup, LookupKind, SearchReply},
    identity::{KeyRole, PrivateKeys},
    router_info::{Options, build_unpublished},
};
use lookup::{Answer, Pending, Query};
use std::time::Duration;
fn query() -> Query {
    Query {
        peer: RouterHash::from_bytes([4; 32]),
        id: MessageId::new(123),
        expires: Timestamp::from_millis(110_000),
        until: t(10),
        network: 2,
        max_age: Duration::from_secs(5),
        future_skew: Duration::ZERO,
    }
}
fn lookup_for(key: Hash32) -> Lookup<'static> {
    Lookup {
        key,
        from: RouterHash::from_bytes([2; 32]),
        kind: LookupKind::RouterInfo,
        tunnel: Some(TunnelId::new(3)),
        excluded: vec![],
        encryption: None,
    }
}
fn attempt(target: Hash32) -> (Pending, ReplyKey) {
    let (public, mut rx) = router();
    let (wire, pending) = query()
        .seal(lookup_for(target), &public, WALL, t(0), 1024)
        .unwrap();
    let key = read_key(&mut rx, &wire, target);
    (pending, key)
}
fn read_key(rx: &mut RouterReceiver, wire: &[u8], target: Hash32) -> ReplyKey {
    rx.open(&outer(wire), WALL, |m| {
        let Payload::Lookup(request) = m.decode(WALL).unwrap() else {
            panic!()
        };
        assert_eq!(request.key, target);
        let Some(ReplyEncryption::Ecies {
            session,
            tags: [tag],
        }) = request.encryption
        else {
            panic!()
        };
        ReplyKey::new(Zeroizing::new(*session), *tag).unwrap()
    })
    .unwrap()
}
#[test]
fn encrypted_hints_must_match_target_and_responder() {
    let target = Hash32::filled(1);
    for (key, from, valid) in [
        (target, query().peer, true),
        (Hash32::filled(5), query().peer, false),
        (target, RouterHash::from_bytes([6; 32]), false),
    ] {
        let (mut pending, credential) = attempt(target);
        let payload = SearchReply {
            key,
            from,
            routers: vec![],
        }
        .encode()
        .unwrap();
        let wire = credential
            .seal(msg(Kind::DatabaseSearchReply, &payload), WALL, 1024)
            .unwrap();
        let answer = pending.open(&outer(&wire), WALL, t(1));
        if valid {
            assert!(matches!(answer, Ok(Answer::Hints(_))));
        } else {
            assert_eq!(answer.err(), Some(Error::Invalid));
        }
        assert_eq!(
            pending.open(&outer(&wire), WALL, t(2)).err(),
            Some(Error::Replay)
        );
    }
}
#[test]
fn encrypted_store_requires_matching_verified_router_info() {
    let keys = PrivateKeys::generate(KeyRole::Router).unwrap();
    let hash = *keys.identity().ident_hash();
    for (target, net, published, corrupt, valid) in [
        (hash, 2, 100_000, false, true),
        (hash, 2, 100_000, true, false),
        (hash, 3, 100_000, false, false),
        (hash, 2, 94_999, false, false),
        (hash, 2, 100_001, false, false),
        (Hash32::filled(4), 2, 100_000, false, false),
    ] {
        let (mut pending, credential) = attempt(target);
        let mut info = build_unpublished(
            &keys,
            Timestamp::from_millis(published),
            net,
            &Options::new(),
        )
        .unwrap();
        if corrupt {
            *info.last_mut().unwrap() ^= 1;
        }
        let store = i2np::database_store(0, &info, None).unwrap();
        let wire = credential
            .seal(msg(Kind::DatabaseStore, &store), WALL, 2048)
            .unwrap();
        let result = pending.open(&outer(&wire), WALL, t(2));
        if valid {
            assert!(matches!(result,Ok(Answer::Router(raw)) if raw==info));
        } else {
            assert_eq!(result.err(), Some(Error::Invalid));
        }
    }
}
#[test]
fn credentials_are_per_attempt_and_cannot_be_overridden() {
    let target = Hash32::filled(1);
    let (mut a, key) = attempt(target);
    let (mut b, _) = attempt(target);
    let wire = key.seal(data(), WALL, 48).unwrap();
    assert_eq!(
        b.open(&outer(&wire), WALL, t(2)).err(),
        Some(Error::Authentication)
    );
    assert_eq!(
        a.open(&outer(&wire), WALL, t(2)).err(),
        Some(Error::Invalid)
    );
    assert!(!b.expire(t(9)).unwrap());
    assert!(b.expire(t(10)).unwrap());
    let (public, _) = router();
    let mut request = lookup_for(target);
    request.encryption = Some(ReplyEncryption::Ecies {
        session: &[7; 32],
        tags: &[[8; 8]],
    });
    assert_eq!(
        query().seal(request, &public, WALL, t(0), 1024).err(),
        Some(Error::Invalid)
    );
    let mut request = lookup_for(target);
    request.tunnel = None;
    assert_eq!(
        query().seal(request, &public, WALL, t(0), 1024).err(),
        Some(Error::Invalid)
    );
}

use lookup::Registry;
fn hints(key: ReplyKey, target: Hash32) -> Vec<u8> {
    let bytes = SearchReply {
        key: target,
        from: query().peer,
        routers: vec![],
    }
    .encode()
    .unwrap();
    key.seal(msg(Kind::DatabaseSearchReply, &bytes), WALL, 1024)
        .unwrap()
}
#[test]
fn registry_routes_reordered_replies_without_trusting_outer_ids() {
    let mut registry = Registry::new(2).unwrap();
    let target = Hash32::filled(1);
    let (a, ka) = attempt(target);
    let (b, kb) = attempt(target);
    let first = registry.register(a, t(0)).unwrap();
    let second = registry.register(b, t(0)).unwrap();
    assert_ne!(first, second);
    let wa = hints(ka, target);
    let wb = hints(kb, target);
    let mut forged = wa.clone();
    forged[4..12].copy_from_slice(&wb[4..12]);
    assert_eq!(
        registry.open(&outer(&forged), WALL, t(1)).err(),
        Some(Error::Authentication)
    );
    for (id, wire) in [(second, wb), (first, wa)] {
        let result = registry.open(&outer(&wire), WALL, t(2)).unwrap();
        assert_eq!(result.attempt, id);
        assert!(matches!(result.answer, Ok(Answer::Hints(_))));
        assert_eq!(
            registry.open(&outer(&wire), WALL, t(2)).err(),
            Some(Error::Authentication)
        );
    }
    assert!(registry.expire(t(10)).unwrap().is_empty());
}
#[test]
fn registry_cancel_releases_capacity_without_reusing_handles() {
    assert!(Registry::new(0).is_err());
    assert!(Registry::new(257).is_err());
    let mut registry = Registry::new(1).unwrap();
    let target = Hash32::filled(1);
    let (a, ka) = attempt(target);
    let old = registry.register(a, t(0)).unwrap();
    assert_eq!(
        registry.register(attempt(target).0, t(0)),
        Err(Error::Capacity)
    );
    assert!(registry.cancel(old));
    let (b, kb) = attempt(target);
    let live = registry.register(b, t(1)).unwrap();
    assert!(!registry.cancel(old));
    assert_eq!(
        registry.open(&outer(&hints(ka, target)), WALL, t(2)).err(),
        Some(Error::Authentication)
    );
    let result = registry
        .open(&outer(&hints(kb, Hash32::filled(2))), WALL, t(3))
        .unwrap();
    assert_eq!(result.attempt, live);
    assert_eq!(result.answer.err(), Some(Error::Invalid));
    assert!(!registry.cancel(live));
    assert!(registry.expire(t(10)).unwrap().is_empty());
}
#[test]
fn registry_late_packet_expires_once_and_rollback_cannot_revive() {
    let mut registry = Registry::new(1).unwrap();
    let target = Hash32::filled(1);
    let (pending, key) = attempt(target);
    let id = registry.register(pending, t(0)).unwrap();
    let wire = hints(key, target);
    assert_eq!(
        registry.open(&outer(&wire), WALL, t(10)).err(),
        Some(Error::Authentication)
    );
    assert_eq!(
        registry.open(&outer(&wire), WALL, t(9)).err(),
        Some(Error::Time)
    );
    assert!(!registry.cancel(id));
    assert_eq!(registry.expire(t(10)).unwrap(), [id]);
    assert!(registry.expire(t(11)).unwrap().is_empty());
}

#[test]
fn rejected_handoff_leaves_no_reply_key_or_timeout() {
    let (public, mut rx) = router();
    let mut registry = Registry::new(1).unwrap();
    let target = Hash32::filled(1);
    let abandoned = {
        let offer = registry
            .prepare(query(), lookup_for(target), &public, WALL, t(0), 1024)
            .unwrap();
        read_key(&mut rx, offer.bytes(), target)
    };
    let accepted = registry
        .prepare(query(), lookup_for(target), &public, WALL, t(1), 1024)
        .unwrap();
    let wire = accepted.bytes().to_vec();
    let id = accepted.commit();
    let live = read_key(&mut rx, &wire, target);
    assert_eq!(
        registry
            .open(&outer(&hints(abandoned, target)), WALL, t(2))
            .err(),
        Some(Error::Authentication)
    );
    let response = registry
        .open(&outer(&hints(live, target)), WALL, t(3))
        .unwrap();
    assert_eq!(response.attempt, id);
    assert!(matches!(response.answer, Ok(Answer::Hints(_))));
    assert!(registry.expire(t(10)).unwrap().is_empty());
}
#[test]
fn failed_seal_and_full_queue_preserve_attempt_deadlines() {
    let (public, _) = router();
    let mut registry = Registry::new(1).unwrap();
    let target = Hash32::filled(1);
    assert_eq!(
        registry
            .prepare(query(), lookup_for(target), &public, WALL, t(1), 1)
            .err(),
        Some(Error::Length)
    );
    let id = registry
        .prepare(query(), lookup_for(target), &public, WALL, t(2), 1024)
        .unwrap()
        .commit();
    assert_eq!(
        registry
            .prepare(query(), lookup_for(target), &public, WALL, t(1), 1024)
            .err(),
        Some(Error::Time)
    );
    for now in [9, 10] {
        assert_eq!(
            registry
                .prepare(query(), lookup_for(target), &public, WALL, t(now), 1)
                .err(),
            Some(Error::Capacity)
        );
    }
    assert_eq!(registry.expire(t(10)).unwrap(), [id]);
    assert!(registry.expire(t(11)).unwrap().is_empty());
}
#[test]
fn dropping_second_offer_cannot_cancel_committed_sibling() {
    let (public, _) = router();
    let mut registry = Registry::new(2).unwrap();
    let target = Hash32::filled(7);
    let first = registry
        .prepare(query(), lookup_for(target), &public, WALL, t(0), 1024)
        .unwrap()
        .commit();
    drop(
        registry
            .prepare(query(), lookup_for(target), &public, WALL, t(1), 1024)
            .unwrap(),
    );
    assert_eq!(registry.expire(t(10)).unwrap(), [first]);
}

use ghosts_i2p_protocol::i2np::Format;
fn frame(budget: usize) -> lookup::Frame {
    lookup::Frame {
        id: MessageId::new(99),
        budget,
    }
}
#[test]
fn full_frame_exact_budget_and_queue_rejection() {
    let (public, mut rx) = router();
    let target = Hash32::filled(1);
    let mut registry = Registry::new(1).unwrap();
    // 16 outer + 52 Noise N + 7 datetime + 13 compact clove + 112 lookup.
    for budget in [0, 15, 199] {
        assert_eq!(
            registry
                .prepare_full(
                    query(),
                    lookup_for(target),
                    &public,
                    WALL,
                    t(0),
                    frame(budget)
                )
                .err(),
            Some(Error::Length)
        );
    }
    let rejected = registry
        .prepare_full(query(), lookup_for(target), &public, WALL, t(0), frame(200))
        .unwrap();
    assert_eq!(rejected.bytes().len(), 200);
    drop(rejected);
    let mut q = query();
    q.expires = Timestamp::from_millis(110_999);
    let accepted = registry
        .prepare_full(q, lookup_for(target), &public, WALL, t(0), frame(200))
        .unwrap();
    let message = Message::parse(Format::Full, accepted.bytes()).unwrap();
    assert_eq!(message.id(), MessageId::new(99));
    assert_eq!(message.expires(), Timestamp::from_millis(110_000));
    let key = read_key(&mut rx, message.payload(), target);
    let id = accepted.commit();
    let response = outer(&hints(key, target)).encode(Format::Full).unwrap();
    for n in 0..response.len() {
        assert!(registry.open_full(&response[..n], WALL, t(1)).is_err());
    }
    let mut bad = response.clone();
    bad[15] ^= 1;
    assert!(registry.open_full(&bad, WALL, t(1)).is_err());
    let mut extended = response.clone();
    extended.push(0);
    assert!(registry.open_full(&extended, WALL, t(1)).is_err());
    let result = registry.open_full(&response, WALL, t(2)).unwrap();
    assert_eq!(result.attempt, id);
    assert!(matches!(result.answer, Ok(Answer::Hints(_))));
    assert!(registry.expire(t(10)).unwrap().is_empty());
}

#[test]
fn tunneled_leaseset_lookup_returns_verified_signed_store() {
    let keys = PrivateKeys::generate(KeyRole::Destination).unwrap();
    let encryption = X25519Private::from_bytes(&[9; 32]);
    let published = Timestamp::from_millis(90_000);
    let expires = Timestamp::from_millis(180_000);
    let body = build_standard(
        &keys,
        &encryption,
        published,
        Publication::Public,
        &[ghosts_i2p_protocol::lease_set::Lease {
            gateway: RouterHash::from_bytes([3; 32]),
            tunnel: TunnelId::new(5),
            expires,
        }],
    )
    .unwrap();
    let target = Hash32::from_bytes(*keys.identity().ident_hash().as_bytes());
    let lookup = Lookup {
        key: target,
        from: RouterHash::from_bytes([2; 32]),
        kind: LookupKind::LeaseSet,
        tunnel: Some(TunnelId::new(3)),
        excluded: vec![],
        encryption: None,
    };
    let (payload, mut pending) = query().prepare_plain(lookup, WALL, t(0)).unwrap();
    let request = Message::new(
        Kind::DatabaseLookup,
        MessageId::new(1),
        Timestamp::from_millis(110_000),
        &payload,
    )
    .unwrap();
    let Payload::Lookup(parsed) = request.decode(WALL).unwrap() else {
        panic!()
    };
    assert_eq!(parsed.kind, LookupKind::LeaseSet);
    assert_eq!(parsed.key, target);
    let Some(ReplyEncryption::Ecies {
        session,
        tags: [tag],
    }) = parsed.encryption
    else {
        panic!()
    };
    let reply_key = ReplyKey::new(Zeroizing::new(*session), *tag).unwrap();
    let store = database_store(STANDARD, &body, None).unwrap();
    let store_message = Message::new(
        Kind::DatabaseStore,
        MessageId::new(7),
        Timestamp::from_millis(110_000),
        &store,
    )
    .unwrap();
    let wire = reply_key.seal(store_message, WALL, 4096).unwrap();
    let outer = Message::new(
        Kind::Garlic,
        MessageId::new(8),
        Timestamp::from_millis(110_000),
        &wire,
    )
    .unwrap();
    let answer = pending.open(&outer, WALL, t(1)).unwrap();
    assert!(matches!(answer, Answer::Leases(raw) if raw == body));
}

#[test]
fn tunneled_encrypted_leaseset_lookup_returns_verified_outer() {
    use ghosts_i2p_core::wire::{RouterHash, TunnelId};
    use ghosts_i2p_protocol::{
        identity::{KeyRole, PrivateKeys},
        lease_set::{
            AuthMethod, EncryptedLeaseSet, Lease, Publication, build_encrypted, build_standard,
        },
    };
    let keys = PrivateKeys::generate(KeyRole::Destination).unwrap();
    let encryption = X25519Private::from_bytes(&[9; 32]);
    let published = Timestamp::from_millis(90_000);
    let expires = Timestamp::from_millis(180_000);
    let inner = build_standard(
        &keys,
        &encryption,
        published,
        Publication::Public,
        &[Lease {
            gateway: RouterHash::from_bytes([3; 32]),
            tunnel: TunnelId::new(5),
            expires,
        }],
    )
    .unwrap();
    let outer_body =
        build_encrypted(&keys, STANDARD, &inner, published, &AuthMethod::None).unwrap();
    let parsed_outer = EncryptedLeaseSet::parse(&outer_body).unwrap();
    let target = Hash32::from_bytes(parsed_outer.store_hash());
    let lookup = Lookup {
        key: target,
        from: RouterHash::from_bytes([2; 32]),
        kind: LookupKind::LeaseSet,
        tunnel: Some(TunnelId::new(3)),
        excluded: vec![],
        encryption: None,
    };
    let (payload, mut pending) = query().prepare_plain(lookup, WALL, t(0)).unwrap();
    let request = Message::new(
        Kind::DatabaseLookup,
        MessageId::new(1),
        Timestamp::from_millis(110_000),
        &payload,
    )
    .unwrap();
    let Payload::Lookup(parsed) = request.decode(WALL).unwrap() else {
        panic!()
    };
    let Some(ReplyEncryption::Ecies {
        session,
        tags: [tag],
    }) = parsed.encryption
    else {
        panic!()
    };
    let reply_key = ReplyKey::new(Zeroizing::new(*session), *tag).unwrap();
    let store =
        database_store(ghosts_i2p_protocol::lease_set::ENCRYPTED, &outer_body, None).unwrap();
    let store_message = Message::new(
        Kind::DatabaseStore,
        MessageId::new(7),
        Timestamp::from_millis(110_000),
        &store,
    )
    .unwrap();
    let wire = reply_key.seal(store_message, WALL, 4096).unwrap();
    let outer = Message::new(
        Kind::Garlic,
        MessageId::new(8),
        Timestamp::from_millis(110_000),
        &wire,
    )
    .unwrap();
    let answer = pending.open(&outer, WALL, t(1)).unwrap();
    assert!(matches!(answer, Answer::EncryptedLeases(raw) if raw == outer_body));
}
