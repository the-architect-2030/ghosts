use ghosts_i2p_core::{
    time::{Monotonic, Timestamp},
    wire::MessageId,
};
use ghosts_i2p_destination::{
    garlic::{Clove, Delivery},
    ratchet::{Position, existing::*},
    receipts::{Receipt, Response, SessionId},
};
use ghosts_i2p_protocol::i2np::{Format, Kind, Message, Payload};
use zeroize::Zeroizing;
const NOW: Timestamp = Timestamp::from_millis(100_000);
const END: Timestamp = Timestamp::from_millis(105_000);
const T: Monotonic = Monotonic::from_micros(0);
fn sec(n: u64) -> Monotonic {
    Monotonic::from_micros(n * 1_000_000)
}
fn side(role: Role) -> Existing {
    Existing::new(Zeroizing::new([7; 32]), role, SessionId::MIN, T).unwrap()
}
fn pair() -> (Existing, Existing) {
    (side(Role::Initiator), side(Role::Responder))
}
fn clove() -> Clove<'static> {
    Clove {
        delivery: Delivery::Local,
        message: Message::new(Kind::Data, MessageId::new(3), END, b"\0\0\0\x03abc").unwrap(),
    }
}
fn msg(data: &[u8]) -> Message<'_> {
    Message::new(Kind::Garlic, MessageId::new(1), END, data).unwrap()
}
fn send(a: &mut Existing) -> Vec<u8> {
    let outgoing = a.seal(&[clove()], false, 48, NOW, T).unwrap();
    let bytes = outgoing.bytes().to_vec();
    outgoing.commit();
    bytes
}
#[test]
fn full_i2np_and_encrypted_confirmation() {
    let (mut a, mut b) = pair();
    let outgoing = a.seal(&[clove()], true, 52, NOW, T).unwrap();
    assert_eq!(outgoing.bytes().len(), 52);
    let pos = outgoing.position();
    let full = msg(outgoing.bytes()).encode(Format::Full).unwrap();
    outgoing.commit();
    b.open(&Message::parse(Format::Full, &full).unwrap(), NOW, T, |r| {
        assert_eq!(r.response, Response::Queued);
        assert!(matches!(
            r.payload.cloves[0].message.decode(NOW).unwrap(),
            Payload::Data(b"abc")
        ));
    })
    .unwrap();
    let response = b.seal(&[], false, 35, NOW, T).unwrap();
    let wire = response.bytes().to_vec();
    response.commit();
    a.open(&msg(&wire), NOW, T, |r| {
        assert!(r.confirmed == [Receipt::Ack(pos)]);
        assert_eq!(r.response, Response::NotRequested);
    })
    .unwrap();
    assert_eq!(
        a.open(&msg(&wire), NOW, T, |_| panic!()),
        Err(Error::Authentication)
    );
    assert!(a.expire(sec(5)).unwrap().is_empty());
}
#[test]
fn mutations_do_not_spend_receive_keys_or_dispatch() {
    let (mut a, mut b) = pair();
    let valid = send(&mut a);
    for i in 0..valid.len() {
        let mut bad = valid.clone();
        bad[i] ^= 1;
        assert!(b.open(&msg(&bad), NOW, T, |_| panic!()).is_err());
        assert!(b.open(&msg(&valid[..i]), NOW, T, |_| panic!()).is_err());
    }
    assert_eq!(
        a.open(&msg(&valid), NOW, T, |_| panic!()),
        Err(Error::Authentication)
    );
    assert_eq!(b.open(&msg(&valid), NOW, sec(1), |_| 42), Ok(42));
    assert_eq!(
        b.open(&msg(&valid), NOW, sec(1), |_| panic!()),
        Err(Error::Authentication)
    );
}
#[test]
fn receive_window_limits_out_of_order_and_stale_tags() {
    let (mut a, mut b) = pair();
    let messages: Vec<_> = (0..65).map(|_| send(&mut a)).collect();
    let mut open = |n: usize| b.open(&msg(&messages[n]), NOW, T, |_| ());
    assert_eq!(open(32), Err(Error::Authentication));
    open(31).unwrap();
    open(2).unwrap();
    open(32).unwrap();
    assert_eq!(open(0), Err(Error::Authentication));
    open(1).unwrap();
    open(63).unwrap();
    open(64).unwrap();
    assert_eq!(open(30), Err(Error::Authentication));
}
#[test]
fn configured_receive_window_bounds_and_out_of_order_delivery() {
    let root = || Zeroizing::new([7; 32]);
    assert_eq!(
        Existing::new_with_window(root(), Role::Responder, SessionId::MIN, T, 23).err(),
        Some(Error::Window)
    );
    assert_eq!(
        Existing::new_with_window(root(), Role::Responder, SessionId::MIN, T, 801).err(),
        Some(Error::Window)
    );
    assert!(Existing::new_with_window(root(), Role::Responder, SessionId::MIN, T, 24).is_ok());
    assert!(Existing::new_with_window(root(), Role::Responder, SessionId::MIN, T, 800).is_ok());

    let mut a = Existing::new(root(), Role::Initiator, SessionId::MIN, T).unwrap();
    let mut b = Existing::new_with_window(root(), Role::Responder, SessionId::MIN, T, 64).unwrap();
    let messages: Vec<_> = (0..130).map(|_| send(&mut a)).collect();
    let mut open = |n: usize| b.open(&msg(&messages[n]), NOW, T, |_| ());
    assert_eq!(open(64), Err(Error::Authentication));
    open(63).unwrap();
    open(0).unwrap();
    open(127).unwrap();
    assert_eq!(open(63), Err(Error::Authentication));
    open(64).unwrap();
}

#[test]
fn failed_preflight_and_abandoned_send_have_distinct_effects() {
    let (mut a, mut b) = pair();
    assert!(a.seal(&[clove()], true, 51, NOW, T).is_err());
    let discarded = a.seal(&[clove()], true, 52, NOW, T).unwrap();
    assert_eq!(discarded.position().index, 0);
    let tag = discarded.bytes()[4..12].to_vec();
    drop(discarded);
    let next = a.seal(&[clove()], true, 52, NOW, T).unwrap();
    assert_eq!(next.position().index, 1);
    assert_ne!(&next.bytes()[4..12], tag);
    b.open(&msg(next.bytes()), NOW, T, |_| ()).unwrap();
    next.commit();
    assert!(
        a.expire(sec(4)).unwrap()
            == [Receipt::Ack(Position {
                tagset: 0,
                index: 1
            })]
    );
}
#[test]
fn age_limits_clock_rollback_and_invalid_root() {
    assert_eq!(
        Existing::new(Zeroizing::new([0; 32]), Role::Initiator, SessionId::MIN, T).err(),
        Some(Error::InvalidKey)
    );
    let (mut a, mut b) = pair();
    let data = send(&mut a);
    assert_eq!(
        a.seal(&[clove()], false, 100, NOW, sec(480)).err(),
        Some(Error::Time)
    );
    assert_eq!(
        a.seal(&[clove()], false, 100, NOW, sec(479)).err(),
        Some(Error::Time)
    );
    b.open(&msg(&data), NOW, sec(599), |_| ()).unwrap();
    assert_eq!(
        b.open(&msg(&data), NOW, sec(600), |_| panic!()),
        Err(Error::Time)
    );
}

#[test]
fn receive_only_grace_confirms_pending_work_without_promising_a_reply() {
    let (mut a, mut b) = pair();
    let outgoing = a.seal(&[clove()], true, 52, NOW, sec(479)).unwrap();
    let pos = outgoing.position();
    b.open(&msg(outgoing.bytes()), NOW, sec(479), |_| ())
        .unwrap();
    outgoing.commit();
    let reply = b.seal(&[], true, 39, NOW, sec(479)).unwrap();
    a.open(&msg(reply.bytes()), NOW, sec(480), |r| {
        assert_eq!(r.response, Response::Unavailable);
        assert!(r.confirmed == [Receipt::Ack(pos)]);
    })
    .unwrap();
    reply.commit();
    assert!(a.expire(sec(600)).unwrap().is_empty());
    assert_eq!(
        a.seal(&[clove()], false, 48, NOW, sec(600)).err(),
        Some(Error::Time)
    );
}
#[test]
fn late_packet_cleanup_retains_timeout_once() {
    let (mut a, mut b) = pair();
    let request = a.seal(&[clove()], true, 52, NOW, T).unwrap();
    let pos = request.position();
    request.commit();
    let incoming = send(&mut b);
    assert_eq!(
        a.open(&msg(&incoming), NOW, sec(600), |_| panic!()),
        Err(Error::Time)
    );
    assert!(a.expire(sec(600)).unwrap() == [Receipt::Ack(pos)]);
    assert!(a.expire(sec(601)).unwrap().is_empty());
    assert_eq!(
        a.open(&msg(&incoming), NOW, sec(599), |_| panic!()),
        Err(Error::Time)
    );
}
#[test]
fn explicit_shutdown_is_terminal_and_idempotent() {
    let (mut a, mut b) = pair();
    let incoming = send(&mut b);
    a.shutdown();
    a.shutdown();
    assert_eq!(
        a.open(&msg(&incoming), NOW, T, |_| panic!()),
        Err(Error::Closed)
    );
    assert_eq!(
        a.seal(&[clove()], false, 48, NOW, T).err(),
        Some(Error::Closed)
    );
    assert_eq!(a.expire(T).err(), Some(Error::Closed));
}

use table::Table;
#[test]
fn generation_routing_removal_and_reinstallation() {
    let mut table = Table::default();
    for n in [1, 2] {
        table
            .install(
                Zeroizing::new([n; 32]),
                Role::Responder,
                SessionId::new(n.into()).unwrap(),
                T,
            )
            .unwrap();
    }
    for n in [2, 1] {
        let id = SessionId::new(n.into()).unwrap();
        let mut sender = Existing::new(Zeroizing::new([n; 32]), Role::Initiator, id, T).unwrap();
        let request = sender.seal(&[clove()], true, 52, NOW, T).unwrap();
        let wire = request.bytes().to_vec();
        request.commit();
        assert_eq!(table.open(&msg(&wire), NOW, T, |owner, _| owner), Ok(id));
        let ack = table.seal(id, &[], false, 35, NOW, T).unwrap();
        sender
            .open(&msg(ack.bytes()), NOW, T, |r| {
                assert_eq!(r.confirmed.len(), 1)
            })
            .unwrap();
        ack.commit();
        assert!(table.remove(id));
        assert_eq!(
            table.open(&msg(&wire), NOW, T, |_, _| panic!()),
            Err(Error::Authentication)
        );
        assert_eq!(
            table.install(Zeroizing::new([3; 32]), Role::Responder, id, T),
            Err(Error::Generation)
        );
        assert_eq!(
            table.install(
                Zeroizing::new([n; 32]),
                Role::Responder,
                SessionId::new(3).unwrap(),
                T
            ),
            Err(Error::Collision)
        );
    }
}
#[test]
fn expiration_preserves_generation_and_cancellation_is_final() {
    let mut table = Table::default();
    for n in [1, 2] {
        let id = SessionId::new(n.into()).unwrap();
        table
            .install(Zeroizing::new([n; 32]), Role::Initiator, id, T)
            .unwrap();
        table
            .seal(id, &[clove()], true, 52, NOW, T)
            .unwrap()
            .commit();
    }
    table.remove(SessionId::MIN);
    let expired = table.expire(sec(600)).unwrap();
    assert!(
        expired
            == [(
                SessionId::new(2).unwrap(),
                Receipt::Ack(Position {
                    tagset: 0,
                    index: 0
                })
            )]
    );
    assert!(table.expire(sec(600)).unwrap().is_empty());
    assert_eq!(table.expire(sec(599)).err(), Some(Error::Time));
    table.shutdown();
    assert_eq!(table.expire(sec(601)).err(), Some(Error::Closed));
}
#[test]
fn full_table_requires_explicit_cleanup() {
    let mut table = Table::default();
    for n in 1u8..=32 {
        table
            .install(
                Zeroizing::new([n; 32]),
                Role::Responder,
                SessionId::new(n.into()).unwrap(),
                T,
            )
            .unwrap();
    }
    let next = SessionId::new(33).unwrap();
    assert_eq!(
        table.install(Zeroizing::new([33; 32]), Role::Responder, next, T),
        Err(Error::Capacity)
    );
    table.remove(SessionId::MIN);
    table
        .install(Zeroizing::new([33; 32]), Role::Responder, next, T)
        .unwrap();
}

#[test]
fn changing_roles_cannot_restore_retired_root() {
    let mut table = Table::default();
    table
        .install(Zeroizing::new([8; 32]), Role::Initiator, SessionId::MIN, T)
        .unwrap();
    table.remove(SessionId::MIN);
    let next = SessionId::new(2).unwrap();
    assert_eq!(
        table.install(Zeroizing::new([8; 32]), Role::Responder, next, T),
        Err(Error::Collision)
    );
    table
        .install(Zeroizing::new([9; 32]), Role::Responder, next, T)
        .unwrap();
}

fn rotate(a: &mut Existing, b: &mut Existing, n: u16) {
    let forward = a.control(Control::Forward, 66, T).unwrap();
    assert_eq!(
        forward.len(),
        if n == 1 || n.is_multiple_of(2) {
            66
        } else {
            34
        }
    );
    b.open(&msg(&forward), NOW, T, |r| {
        let key = r.payload.forward.unwrap();
        assert_eq!(key.id, n / 2);
        assert_eq!(key.public.is_some(), n == 1 || n.is_multiple_of(2));
        assert_eq!(key.request_reverse, n % 2 == 1);
    })
    .unwrap();
    let reply = b.control(Control::Reverse, 66, T).unwrap();
    assert_eq!(reply.len(), if n % 2 == 1 { 66 } else { 34 });
    a.open(&msg(&reply), NOW, T, |r| {
        let key = r.payload.reverse.unwrap();
        assert_eq!(key.id, (n - 1) / 2);
        assert_eq!(key.public.is_some(), n % 2 == 1);
    })
    .unwrap();
}
#[test]
fn alternating_dh_steps_bind_acks_to_fresh_tagsets() {
    let (mut a, mut b) = pair();
    for n in 1..=7 {
        rotate(&mut a, &mut b, n);
        let packet = a.seal(&[clove()], true, 52, NOW, T).unwrap();
        let pos = Position {
            tagset: n,
            index: 0,
        };
        assert!(packet.position() == pos);
        b.open(&msg(packet.bytes()), NOW, T, |r| {
            assert_eq!(r.response, Response::Queued)
        })
        .unwrap();
        packet.commit();
        assert_eq!(b.control(Control::Reverse, 66, T), Err(Error::Rotation));
        let ack = b.seal(&[], false, 35, NOW, T).unwrap();
        a.open(&msg(ack.bytes()), NOW, T, |r| {
            assert!(r.confirmed == [Receipt::Ack(pos)])
        })
        .unwrap();
        ack.commit();
    }
    assert!(a.expire(sec(4)).unwrap().is_empty());
}
#[test]
fn retries_reencrypt_without_installing_twice() {
    let (mut a, mut b) = pair();
    assert_eq!(a.control(Control::Forward, 65, T), Err(Error::Length));
    let proposal = a.control(Control::Forward, 66, T).unwrap();
    let mut bad = proposal.clone();
    bad[65] ^= 1;
    assert_eq!(
        b.open(&msg(&bad), NOW, T, |_| panic!()),
        Err(Error::Authentication)
    );
    assert_eq!(b.control(Control::Reverse, 66, T), Err(Error::Rotation));
    b.open(&msg(&proposal), NOW, T, |_| ()).unwrap();
    let lost = b.control(Control::Reverse, 66, T).unwrap();
    let retry = a.control(Control::Forward, 66, T).unwrap();
    assert_ne!(proposal, retry);
    b.open(&msg(&retry), NOW, T, |_| ()).unwrap();
    let reply = b.control(Control::Reverse, 66, T).unwrap();
    assert_ne!(reply, lost);
    a.open(&msg(&reply), NOW, T, |_| ()).unwrap();
    a.open(&msg(&lost), NOW, T, |_| ()).unwrap();
    assert_eq!(
        a.open(&msg(&reply), NOW, T, |_| panic!()),
        Err(Error::Authentication)
    );
    let packet = send(&mut a);
    b.open(&msg(&packet), NOW, T, |_| ()).unwrap();
}
#[test]
fn previous_set_grace_expires_and_older_generations_are_evicted() {
    let (mut a, mut b) = pair();
    let delayed = send(&mut a);
    let expired = send(&mut a);
    rotate(&mut a, &mut b, 1);
    let current = send(&mut a);
    b.open(&msg(&current), NOW, T, |_| ()).unwrap();
    b.open(&msg(&delayed), NOW, sec(179), |_| ()).unwrap();
    assert_eq!(
        b.open(&msg(&expired), NOW, sec(180), |_| panic!()),
        Err(Error::Authentication)
    );
    let (mut a, mut b) = pair();
    let old = send(&mut a);
    rotate(&mut a, &mut b, 1);
    rotate(&mut a, &mut b, 2);
    assert_eq!(
        b.open(&msg(&old), NOW, T, |_| panic!()),
        Err(Error::Authentication)
    );
}
#[test]
fn simultaneous_rotation_routes_both_chains_through_tables() {
    let mut a = Table::default();
    let mut b = Table::default();
    let id = SessionId::MIN;
    a.install(Zeroizing::new([9; 32]), Role::Initiator, id, T)
        .unwrap();
    b.install(Zeroizing::new([9; 32]), Role::Responder, id, T)
        .unwrap();
    let a1 = a.control(id, Control::Forward, 66, T).unwrap();
    let b1 = b.control(id, Control::Forward, 66, T).unwrap();
    a.open(&msg(&b1), NOW, T, |_, _| ()).unwrap();
    b.open(&msg(&a1), NOW, T, |_, _| ()).unwrap();
    let a2 = a.control(id, Control::Reverse, 66, T).unwrap();
    let b2 = b.control(id, Control::Reverse, 66, T).unwrap();
    a.open(&msg(&b2), NOW, T, |_, _| ()).unwrap();
    b.open(&msg(&a2), NOW, T, |_, _| ()).unwrap();
    let a3 = a.seal(id, &[clove()], false, 48, NOW, T).unwrap();
    assert_eq!(a3.position().tagset, 1);
    b.open(&msg(a3.bytes()), NOW, T, |owner, _| assert_eq!(owner, id))
        .unwrap();
    a3.commit();
    let b3 = b.seal(id, &[clove()], false, 48, NOW, T).unwrap();
    assert_eq!(b3.position().tagset, 1);
    a.open(&msg(b3.bytes()), NOW, T, |owner, _| assert_eq!(owner, id))
        .unwrap();
    b3.commit();
}

use ghosts_i2p_crypto::modern::x25519::X25519Private;
use handshake::{Listener, initiate};
#[test]
fn decoded_ik_to_rotating_encrypted_garlic() {
    let alice = X25519Private::from_bytes(&[5; 32]);
    let bob = X25519Private::from_bytes(&[9; 32]);
    let (first, pending) = initiate(&alice, &bob.public_key(), clove().message, NOW, T).unwrap();
    let mut listener = Listener::new(bob);
    let (accepted, id) = listener
        .accept(&first, &alice.public_key(), NOW, T, |m| m.id())
        .unwrap();
    assert_eq!(id, MessageId::new(3));
    let (reply, mut b) = accepted
        .respond(clove().message, SessionId::MIN, NOW, T)
        .unwrap();
    let (mut a, ()) = pending
        .finish(&reply, SessionId::new(2).unwrap(), NOW, T, |m| {
            assert!(matches!(m.decode(NOW), Ok(Payload::Data(b"abc"))))
        })
        .unwrap();
    b.open(&msg(&send(&mut a)), NOW, T, |_| ()).unwrap();
    a.open(&msg(&send(&mut b)), NOW, T, |_| ()).unwrap();
    rotate(&mut a, &mut b, 1);
    rotate(&mut b, &mut a, 1);
    b.open(&msg(&send(&mut a)), NOW, T, |_| ()).unwrap();
    a.open(&msg(&send(&mut b)), NOW, T, |_| ()).unwrap();
}
#[test]
fn ik_attempts_cannot_exchange_replies_or_outlive_deadline() {
    let alice = X25519Private::from_bytes(&[1; 32]);
    let bob = X25519Private::from_bytes(&[2; 32]);
    let public = bob.public_key();
    let start = || initiate(&alice, &public, clove().message, NOW, T).unwrap();
    let mut listener = Listener::new(bob);
    let (first, pending) = start();
    let (_, other) = start();
    let (accepted, _) = listener
        .accept(&first, &alice.public_key(), NOW, T, |_| ())
        .unwrap();
    let (reply, _) = accepted
        .respond(clove().message, SessionId::MIN, NOW, T)
        .unwrap();
    assert_eq!(
        other
            .finish(&reply, SessionId::MIN, NOW, T, |_| panic!())
            .err(),
        Some(Error::Authentication)
    );
    assert_eq!(
        pending
            .finish(&reply, SessionId::MIN, NOW, sec(60), |_| panic!())
            .err(),
        Some(Error::Time)
    );
    let (first, _) = start();
    let (accepted, _) = listener
        .accept(&first, &alice.public_key(), NOW, T, |_| ())
        .unwrap();
    assert_eq!(
        accepted
            .respond(clove().message, SessionId::MIN, NOW, sec(60))
            .err(),
        Some(Error::Time)
    );
}

fn status_wire(sender: &mut Existing, token: MessageId, delivery: Delivery) -> Vec<u8> {
    let body = ghosts_i2p_protocol::i2np::delivery_status(token, NOW);
    let clove = Clove {
        delivery,
        message: Message::new(Kind::DeliveryStatus, MessageId::new(7), END, &body).unwrap(),
    };
    let sealed = sender.seal(&[clove], false, 256, NOW, T).unwrap();
    let wire = sealed.bytes().to_vec();
    sealed.commit();
    wire
}
#[test]
fn encrypted_status_is_bound_to_local_delivery_and_generation() {
    let mut table = Table::default();
    let id = SessionId::MIN;
    let other = SessionId::new(2).unwrap();
    let (a, mut b) = pair();
    table.adopt(a, T).unwrap();
    table
        .install(Zeroizing::new([8; 32]), Role::Initiator, other, T)
        .unwrap();
    let mut c = Existing::new(Zeroizing::new([8; 32]), Role::Responder, other, T).unwrap();
    let token = table.request_status(id, T).unwrap();
    assert_ne!(token.value(), 0);
    let wrong = status_wire(&mut c, token, Delivery::Local);
    table
        .open(&msg(&wrong), NOW, T, |owner, r| {
            assert_eq!(owner, other);
            assert!(r.confirmed.is_empty());
        })
        .unwrap();
    let forwarded = status_wire(
        &mut b,
        token,
        Delivery::Router(ghosts_i2p_core::wire::RouterHash::from_bytes([2; 32])),
    );
    table
        .open(&msg(&forwarded), NOW, T, |_, r| {
            assert!(r.confirmed.is_empty())
        })
        .unwrap();
    let good = status_wire(&mut b, token, Delivery::Local);
    let mut bad = good.clone();
    bad[20] ^= 1;
    assert_eq!(
        table.open(&msg(&bad), NOW, T, |_, _| panic!()),
        Err(Error::Authentication)
    );
    table
        .open(&msg(&good), NOW, T, |owner, r| {
            assert_eq!(owner, id);
            assert!(r.confirmed == [Receipt::Status(token)]);
        })
        .unwrap();
    assert!(!table.cancel_status(id, token));
    let replay = status_wire(&mut b, token, Delivery::Local);
    table
        .open(&msg(&replay), NOW, T, |_, r| {
            assert!(r.confirmed.is_empty())
        })
        .unwrap();
}
#[test]
fn rejected_and_expired_status_tokens_stay_spent() {
    let (mut a, mut b) = pair();
    let cancelled = a.request_status(T).unwrap();
    let expired = a.request_status(T).unwrap();
    assert!(a.cancel_status(cancelled));
    let first = status_wire(&mut b, cancelled, Delivery::Local);
    a.open(&msg(&first), NOW, T, |r| assert!(r.confirmed.is_empty()))
        .unwrap();
    let second = status_wire(&mut b, expired, Delivery::Local);
    a.open(&msg(&second), NOW, sec(4), |r| {
        assert!(r.confirmed.is_empty())
    })
    .unwrap();
    assert!(a.expire(sec(4)).unwrap() == [Receipt::Status(expired)]);
    assert_eq!(a.request_status(sec(480)).err(), Some(Error::Time));
}
#[test]
fn table_adopts_handshake_but_rejects_already_used_chains() {
    let alice = X25519Private::from_bytes(&[1; 32]);
    let bob = X25519Private::from_bytes(&[2; 32]);
    let (first, waiting) = initiate(&alice, &bob.public_key(), clove().message, NOW, T).unwrap();
    let (accepted, _) = Listener::new(bob)
        .accept(&first, &alice.public_key(), NOW, T, |_| ())
        .unwrap();
    let id = SessionId::MIN;
    let (reply, b) = accepted.respond(clove().message, id, NOW, T).unwrap();
    let (mut a, _) = waiting.finish(&reply, id, NOW, T, |_| ()).unwrap();
    let mut table = Table::default();
    table.adopt(b, T).unwrap();
    let wire = send(&mut a);
    table
        .open(&msg(&wire), NOW, T, |owner, _| assert_eq!(owner, id))
        .unwrap();
    assert_eq!(Table::default().adopt(a, T), Err(Error::Generation));
}

#[test]
fn ik_wire_flights_use_points_for_hashing_and_replay() {
    use handshake::{Initiation, Reply};
    let alice = X25519Private::from_bytes(&[3; 32]);
    let bob = X25519Private::from_bytes(&[7; 32]);
    let (first, pending) = initiate(&alice, &bob.public_key(), clove().message, NOW, T).unwrap();
    let mut listener = Listener::new(bob);
    assert_eq!(first.encode(126), Err(Error::Length));
    let wire = first.encode(127).unwrap();
    assert_eq!(wire.len(), 127);
    for n in 0..wire.len() {
        assert!(Initiation::parse(&msg(&wire[..n]), NOW).is_err());
    }
    let mut other = wire.clone();
    other[35] ^= 0xc0;
    let full = msg(&other).encode(Format::Full).unwrap();
    let parsed = Initiation::parse(&Message::parse(Format::Full, &full).unwrap(), NOW).unwrap();
    assert_eq!(parsed.encode(127).unwrap(), other);
    let (accepted, _) = listener
        .accept(&parsed, &alice.public_key(), NOW, T, |_| ())
        .unwrap();
    assert_eq!(
        listener
            .accept(&first, &alice.public_key(), NOW, T, |_| panic!())
            .err(),
        Some(Error::Authentication)
    );
    let (reply, mut b) = accepted
        .respond(clove().message, SessionId::MIN, NOW, T)
        .unwrap();
    assert_eq!(reply.encode(102), Err(Error::Length));
    let mut wire = reply.encode(103).unwrap();
    assert_eq!(wire.len(), 103);
    for n in 0..wire.len() {
        assert!(Reply::parse(&msg(&wire[..n]), NOW).is_err());
    }
    wire[43] ^= 0xc0;
    let full = msg(&wire).encode(Format::Full).unwrap();
    let parsed = Reply::parse(&Message::parse(Format::Full, &full).unwrap(), NOW).unwrap();
    let (mut a, _) = pending
        .finish(&parsed, SessionId::MIN, NOW, T, |_| ())
        .unwrap();
    rotate(&mut a, &mut b, 1);
    b.open(&msg(&send(&mut a)), NOW, T, |_| ()).unwrap();
    a.open(&msg(&send(&mut b)), NOW, T, |_| ()).unwrap();
}
#[test]
fn wire_ik_rejects_invalid_representatives_lengths_and_corruption() {
    use handshake::{Initiation, Reply};
    let alice = X25519Private::from_bytes(&[3; 32]);
    let bob = X25519Private::from_bytes(&[7; 32]);
    let (first, pending) = initiate(&alice, &bob.public_key(), clove().message, NOW, T).unwrap();
    let mut listener = Listener::new(bob);
    let mut wire = first.encode(127).unwrap();
    wire[4..36].fill(255);
    assert_eq!(
        Initiation::parse(&msg(&wire), NOW).err(),
        Some(Error::InvalidKey)
    );
    wire[4..36].fill(0);
    let bad = Initiation::parse(&msg(&wire), NOW).unwrap();
    assert_eq!(
        listener
            .accept(&bad, &alice.public_key(), NOW, T, |_| panic!())
            .err(),
        Some(Error::InvalidKey)
    );
    for n in [0, 31, 32, 79, 80, 95] {
        let shortened = ghosts_i2p_protocol::i2np::length_frame(&wire[4..4 + n]).unwrap();
        assert_eq!(
            Initiation::parse(&msg(&shortened), NOW).err(),
            Some(Error::Length)
        );
    }
    let (accepted, _) = listener
        .accept(&first, &alice.public_key(), NOW, T, |_| ())
        .unwrap();
    let (reply, _) = accepted
        .respond(clove().message, SessionId::MIN, NOW, T)
        .unwrap();
    let mut wire = reply.encode(103).unwrap();
    wire[44] ^= 1;
    let bad = Reply::parse(&msg(&wire), NOW).unwrap();
    assert_eq!(
        pending
            .finish(&bad, SessionId::MIN, NOW, T, |_| panic!())
            .err(),
        Some(Error::Authentication)
    );
    wire[12..44].fill(255);
    assert_eq!(
        Reply::parse(&msg(&wire), NOW).err(),
        Some(Error::InvalidKey)
    );
}

use ghosts_i2p_destination::garlic::replies::Replies;
fn inbound_reply(
    queue: &mut Replies<'_>,
    alice: &X25519Private,
    bob: X25519Private,
) -> (Vec<u8>, Existing) {
    let wire = queue
        .begin(&bob.public_key(), clove().message, 127, NOW, T)
        .unwrap();
    let first = handshake::Initiation::parse(&msg(&wire), NOW).unwrap();
    let (accepted, _) = Listener::new(bob)
        .accept(&first, &alice.public_key(), NOW, T, |_| ())
        .unwrap();
    let (reply, session) = accepted
        .respond(clove().message, SessionId::MIN, NOW, T)
        .unwrap();
    (reply.encode(103).unwrap(), session)
}
#[test]
fn replies_adopt_in_arrival_order_with_original_peer_pin() {
    let alice = X25519Private::from_bytes(&[3; 32]);
    let mut q = Replies::new(&alice, T);
    let mut table = Table::default();
    let bob = X25519Private::from_bytes(&[7; 32]);
    let carol = X25519Private::from_bytes(&[9; 32]);
    let (b, c) = (bob.public_key(), carol.public_key());
    let (rb, mut sb) = inbound_reply(&mut q, &alice, bob);
    let (rc, mut sc) = inbound_reply(&mut q, &alice, carol);
    let id = SessionId::MIN;
    let next = SessionId::new(2).unwrap();
    let mut unknown = rc.clone();
    unknown[4] ^= 1;
    for bad in [&unknown[..], &rc[..80]] {
        assert!(
            q.open(&mut table, &msg(bad), id, NOW, T, |_, _| panic!())
                .is_err()
        );
    }
    assert!(
        q.open(&mut table, &msg(&rc), id, NOW, T, |peer, m| peer == c
            && m.id() == MessageId::new(3))
            .unwrap()
    );
    assert_eq!(
        q.open(&mut table, &msg(&rc), next, NOW, T, |_, _| panic!()),
        Err(Error::Authentication)
    );
    assert_eq!(
        q.open(&mut table, &msg(&rb), id, NOW, T, |_, _| panic!()),
        Err(Error::Generation)
    );
    assert!(
        q.open(&mut table, &msg(&rb), next, NOW, T, |peer, _| peer == b)
            .unwrap()
    );
    for (session, owner) in [(&mut sb, next), (&mut sc, id)] {
        assert_eq!(
            table.open(&msg(&send(session)), NOW, T, |s, _| s),
            Ok(owner)
        );
    }
}
#[test]
fn forged_matching_reply_consumes_only_its_attempt() {
    let alice = X25519Private::from_bytes(&[3; 32]);
    let mut q = Replies::new(&alice, T);
    let mut table = Table::default();
    let (wire, _) = inbound_reply(&mut q, &alice, X25519Private::from_bytes(&[7; 32]));
    let (other, _) = inbound_reply(&mut q, &alice, X25519Private::from_bytes(&[9; 32]));
    let mut forged = wire.clone();
    forged[44] ^= 1;
    for bad in [forged, wire] {
        assert_eq!(
            q.open(
                &mut table,
                &msg(&bad),
                SessionId::MIN,
                NOW,
                T,
                |_, _| panic!()
            ),
            Err(Error::Authentication)
        );
    }
    q.open(&mut table, &msg(&other), SessionId::MIN, NOW, T, |_, _| ())
        .unwrap();
}
#[test]
fn pending_reply_capacity_cancellation_and_deadline() {
    let alice = X25519Private::from_bytes(&[98; 32]);
    let mut q = Replies::new(&alice, T);
    let peer = |i| X25519Private::from_bytes(&[i; 32]).public_key();
    assert_eq!(
        q.begin(&peer(1), clove().message, 126, NOW, T),
        Err(Error::Length)
    );
    for i in 1..=32 {
        q.begin(&peer(i), clove().message, 127, NOW, T).unwrap();
    }
    assert_eq!(
        q.begin(&peer(1), clove().message, 127, NOW, T),
        Err(Error::Collision)
    );
    assert_eq!(
        q.begin(&peer(33), clove().message, 127, NOW, T),
        Err(Error::Capacity)
    );
    assert!(q.cancel(&peer(1)));
    assert!(!q.cancel(&peer(1)));
    q.begin(&peer(33), clove().message, 127, NOW, sec(1))
        .unwrap();
    assert_eq!(q.expire(T), Err(Error::Time));
    assert_eq!(q.expire(sec(59)), Ok(0));
    assert_eq!(q.expire(sec(60)), Ok(31));
    assert_eq!(q.expire(sec(61)), Ok(1));
}

use ghosts_i2p_destination::garlic::replies::ReplyFlight;
fn flight(alice: &X25519Private, q: &mut Replies<'_>) -> (ReplyFlight, Existing) {
    let bob = X25519Private::from_bytes(&[11; 32]);
    let wire = q
        .begin(&bob.public_key(), clove().message, 127, NOW, T)
        .unwrap();
    let first = handshake::Initiation::parse(&msg(&wire), NOW).unwrap();
    let (accepted, _) = Listener::new(bob)
        .accept(&first, &alice.public_key(), NOW, T, |_| ())
        .unwrap();
    ReplyFlight::prepare(accepted, clove().message, SessionId::MIN, 103, NOW, T).unwrap()
}
#[test]
fn lost_first_reply_retransmits_identical_bytes_and_establishes_once() {
    let alice = X25519Private::from_bytes(&[3; 32]);
    let mut q = Replies::new(&alice, T);
    let (mut flight, mut bob) = flight(&alice, &mut q);
    let lost = flight.transmit(NOW, T).unwrap().to_vec();
    let later = Timestamp::from_millis(101_000);
    let retry = flight.transmit(later, sec(1)).unwrap();
    assert_eq!(retry, lost);
    let mut table = Table::default();
    let id = SessionId::MIN;
    q.open(&mut table, &msg(retry), id, later, sec(1), |_, _| ())
        .unwrap();
    assert_eq!(
        q.open(&mut table, &msg(&lost), id, later, sec(1), |_, _| panic!()),
        Err(Error::Authentication)
    );
    assert_eq!(
        table.open(&msg(&send(&mut bob)), later, sec(1), |owner, _| owner),
        Ok(id)
    );
}
#[test]
fn retransmission_stops_at_send_limit_or_expiry() {
    let alice = X25519Private::from_bytes(&[3; 32]);
    let new = || flight(&alice, &mut Replies::new(&alice, T)).0;
    let mut limited = new();
    for _ in 0..12 {
        limited.transmit(NOW, T).unwrap();
    }
    assert_eq!(limited.transmit(NOW, T), Err(Error::Exhausted));
    let mut expired = new();
    expired.transmit(NOW, sec(1)).unwrap();
    assert_eq!(expired.transmit(NOW, T), Err(Error::Time));
    assert_eq!(expired.transmit(END, sec(5)), Err(Error::Time));
    assert_eq!(expired.transmit(NOW, sec(6)), Err(Error::Exhausted));
    assert_eq!(new().transmit(NOW, sec(60)), Err(Error::Time));
}

#[test]
fn table_terminate_emits_terminal_wire_and_removes_generation() {
    let mut table = Table::default();
    let id = SessionId::MIN;
    let mut a = Existing::new(Zeroizing::new([4; 32]), Role::Initiator, id, T).unwrap();
    table
        .install(Zeroizing::new([4; 32]), Role::Responder, id, T)
        .unwrap();
    assert!(table.contains(id));
    assert_eq!(table.send_position(id).unwrap().index, 0);
    let wire = table.terminate(id, 48, T).unwrap();
    assert!(!table.contains(id));
    assert_eq!(table.terminate(id, 48, T), Err(Error::Generation));
    let msg = Message::new(
        Kind::Garlic,
        MessageId::new(3),
        Timestamp::from_millis(200_000),
        &wire,
    )
    .unwrap();
    let mut terminal = false;
    a.open(&msg, NOW, T, |received| {
        terminal = received.payload.termination;
    })
    .unwrap();
    assert!(terminal);
    assert!(!a.can_send());
    assert_eq!(a.send_position(), None);
    assert_eq!(a.terminate(48, T), Err(Error::Closed));
}

#[test]
fn post_quantum_ik_handshake_variants_roundtrip_and_reject_tampering() {
    use ghosts_i2p_crypto::ml_kem::MlKemVariant;
    use ghosts_i2p_destination::ratchet::existing::handshake::{self, Initiation, Reply};
    let alice = X25519Private::from_bytes(&[3; 32]);
    let bob = X25519Private::from_bytes(&[7; 32]);
    for variant in [
        MlKemVariant::MlKem512,
        MlKemVariant::MlKem768,
        MlKemVariant::MlKem1024,
    ] {
        let (first, waiting) = handshake::initiate_with_variant(
            &alice,
            &bob.public_key(),
            Some(variant),
            clove().message,
            NOW,
            T,
        )
        .unwrap();
        let wire = first.encode(4096).unwrap();
        assert!(wire.len() >= 4 + 32 + variant.public_key_len() + 16 + 48);
        let parsed = Initiation::parse_with_variant(&msg(&wire), NOW, Some(variant)).unwrap();
        let standard_parse = Initiation::parse(&msg(&wire), NOW);
        if let Ok(wrong) = standard_parse {
            let mut standard_listener = Listener::new(X25519Private::from_bytes(&[7; 32]));
            assert!(
                standard_listener
                    .accept(&wrong, &alice.public_key(), NOW, T, |_| panic!())
                    .is_err()
            );
        }
        let mut listener = Listener::new(X25519Private::from_bytes(&[7; 32]));
        let (accepted, _) = listener
            .accept_with_variant(&parsed, &alice.public_key(), Some(variant), NOW, T, |_| ())
            .unwrap();
        let (reply, mut responder) = accepted
            .respond(clove().message, SessionId::MIN, NOW, T)
            .unwrap();
        let reply_wire = reply.encode(4096).unwrap();
        assert!(reply_wire.len() >= 4 + 8 + 32 + variant.ciphertext_len() + 16 + 16);
        let reply_parsed =
            Reply::parse_with_variant(&msg(&reply_wire), NOW, Some(variant)).unwrap();
        if let Ok(standard_reply) = Reply::parse(&msg(&reply_wire), NOW) {
            let (_, dummy) = handshake::initiate_with_variant(
                &alice,
                &bob.public_key(),
                Some(variant),
                clove().message,
                NOW,
                T,
            )
            .unwrap();
            assert!(
                dummy
                    .finish(&standard_reply, SessionId::MIN, NOW, T, |_| ())
                    .is_err()
            );
        }
        let (mut initiator, _) = waiting
            .finish(&reply_parsed, SessionId::MIN, NOW, T, |_| ())
            .unwrap();
        // The established PQ handshake yields matching data-phase sessions.
        let wire_a = send(&mut initiator);
        responder.open(&msg(&wire_a), NOW, T, |_| ()).unwrap();
        let wire_b = send(&mut responder);
        initiator.open(&msg(&wire_b), NOW, T, |_| ()).unwrap();

        // Tampering the PQ frame fails authentication and consumes pending state.
        let (first_bad, pending) = handshake::initiate_with_variant(
            &alice,
            &bob.public_key(),
            Some(variant),
            clove().message,
            NOW,
            T,
        )
        .unwrap();
        let mut wire_bad = first_bad.encode(4096).unwrap();
        wire_bad[40] ^= 1;
        let bad = Initiation::parse_with_variant(&msg(&wire_bad), NOW, Some(variant)).unwrap();
        let mut listener = Listener::new(X25519Private::from_bytes(&[7; 32]));
        assert_eq!(
            listener
                .accept_with_variant(
                    &bad,
                    &alice.public_key(),
                    Some(variant),
                    NOW,
                    T,
                    |_| panic!()
                )
                .err(),
            Some(Error::Authentication)
        );
        let (accepted, _) = listener
            .accept_with_variant(
                &first_bad,
                &alice.public_key(),
                Some(variant),
                NOW,
                T,
                |_| (),
            )
            .unwrap();
        let (reply, _) = accepted
            .respond(clove().message, SessionId::MIN, NOW, T)
            .unwrap();
        let mut reply_wire = reply.encode(4096).unwrap();
        reply_wire[50] ^= 1;
        let bad_reply = Reply::parse_with_variant(&msg(&reply_wire), NOW, Some(variant)).unwrap();
        assert_eq!(
            pending
                .finish(&bad_reply, SessionId::MIN, NOW, T, |_| panic!())
                .err(),
            Some(Error::Authentication)
        );
    }
}
