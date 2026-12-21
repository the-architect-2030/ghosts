use super::*;
use crate::config::Hop;
use ghosts_i2p_core::wire::{RouterHash, TunnelId};
use ghosts_i2p_crypto::{modern::x25519::X25519Public, symmetric::chacha::aead_encrypt};

const ID: MessageId = MessageId::new(42);
const WALL: Timestamp = Timestamp::from_millis(120_000);
fn t(sec: u64) -> Monotonic {
    Monotonic::from_micros(sec * 1_000_000)
}
fn target(n: u8) -> Target {
    Target {
        router: RouterHash::from_bytes([n; 32]),
        tunnel: TunnelId::new(n.into()),
    }
}
fn private(n: u8) -> X25519Private {
    X25519Private::from_bytes(&[n; 32])
}
fn route(n: u8) -> Vec<Hop> {
    (1..=n)
        .map(|i| Hop {
            target: target(i),
            key: private(i).public_key(),
        })
        .collect()
}
fn reply(bytes: &[u8], id: MessageId) -> Message<'_> {
    Message::new(
        Kind::ShortTunnelBuildReply,
        id,
        Timestamp::from_millis(180_000),
        bytes,
    )
    .unwrap()
}

// Isolated transit fixture: no registry, forwarding or network state.
fn simulate(n: u8, status: u8) -> (Pending, Vec<u8>, Vec<Layer>) {
    let (pending, data) = Outbound::new(route(n), target(99))
        .unwrap()
        .request(ID, WALL, t(1))
        .unwrap();
    let (data, layers) = transit(data, n, status, ID);
    (pending, data, layers)
}
fn transit(mut data: Vec<u8>, n: u8, status: u8, id: MessageId) -> (Vec<u8>, Vec<Layer>) {
    assert_eq!(data[0], if n <= 4 { 4 } else { 8 });
    let mut layers = Vec::new();
    for i in 1..=n {
        let slots = data[0] as usize;
        let idx = (0..slots)
            .find(|&j| record(&mut data, j)[..16] == [i; 16])
            .unwrap();
        let slot = record(&mut data, idx);
        let key = private(i);
        let mut noise = init_noise_n(key.public_key().as_bytes());
        let x = X25519Public::from_bytes(slot[16..48].try_into().unwrap());
        noise.mix_hash(x.as_bytes());
        noise.mix_key(key.diffie_hellman(&x).unwrap().as_bytes());
        let clear = noise.decrypt_and_hash(&slot[48..]).unwrap();
        let next = if i == n { 99 } else { i + 1 };
        assert_eq!(clear.len(), 154);
        if id == ID && n > 1 {
            assert_eq!(clear[..8], [0, 0, 0, i, 0, 0, 0, next]);
        } else {
            assert_ne!(clear[..4], [0; 4]);
        }
        assert_eq!(clear[8..40], [next; 32]);
        assert_eq!(clear[40], if i == n { 0x40 } else { 0 });
        assert_eq!(clear[41..52], [0, 0, 0, 0, 0, 0, 2, 0, 0, 2, 88]);
        if i == n {
            assert_eq!(clear[52..56], id.value().to_be_bytes());
        }
        let state = State::derive(noise, idx, i == n).unwrap();
        let mut plain = [0; 202];
        if i == 1 {
            plain[201] = status;
        }
        for j in 0..slots {
            let slot = record(&mut data, j);
            let mut nonce = [0; 12];
            nonce[4] = j as u8;
            if j == idx {
                slot.copy_from_slice(
                    &aead_encrypt(&state.key, &nonce, &state.hash, &plain).unwrap(),
                );
            } else {
                chacha20_xor_with_counter(&state.key, 1, &nonce, slot);
            }
        }
        layers.push(state.layer);
    }
    (data, layers)
}
#[test]
fn short_build_forwarding_and_cell_order() {
    for n in [1, 3, 4, 5, 8] {
        let (pending, data, layers) = simulate(n, 0);
        let mut built = pending.finish(&reply(&data, ID), WALL, t(2)).unwrap();
        let mut cell = std::array::from_fn(|i| i as u8);
        let original = cell;
        let dest = built.prepare(&mut cell, t(600)).unwrap();
        assert_eq!(dest.router, target(1).router);
        assert_ne!(cell, original);
        for layer in layers {
            layer.encrypt(&mut cell);
        }
        assert_eq!(cell, original);
        for sec in [599, 601, 600] {
            assert_eq!(built.prepare(&mut cell, t(sec)).err(), Some(Error::Time));
        }
        assert_eq!(cell, original);
    }
}
#[test]
fn reply_failures_are_terminal() {
    for expected in [
        Error::Authentication,
        Error::Reply,
        Error::Length,
        Error::Time,
        Error::Rejected,
    ] {
        let (pending, mut data, _) = simulate(2, u8::from(expected == Error::Rejected));
        if expected == Error::Authentication {
            record(&mut data, pending.states[0].index)[217] ^= 1;
        }
        if expected == Error::Length {
            data.pop();
        }
        let id = if expected == Error::Reply {
            MessageId::new(41)
        } else {
            ID
        };
        let now = if expected == Error::Time { t(31) } else { t(1) };
        assert_eq!(
            pending.finish(&reply(&data, id), WALL, now).err(),
            Some(expected)
        );
    }
}
#[test]
fn invalid_route_shapes() {
    for n in [0, 9] {
        assert_eq!(
            Outbound::new(route(n), target(99)).err(),
            Some(Error::Route)
        );
    }
    for n in [0, 1] {
        assert_eq!(Outbound::new(route(1), target(n)).err(), Some(Error::Route));
    }
    let mut hops = route(2);
    hops[1].key = hops[0].key;
    assert_eq!(Outbound::new(hops, target(99)).err(), Some(Error::Route));
}

#[test]
fn built_route_carries_full_i2np_through_three_layers() {
    use crate::data::{Delivery, endpoint::Endpoint, pack, unpack};
    let (pending, data, layers) = simulate(3, 0);
    let mut path = pending.finish(&reply(&data, ID), WALL, t(2)).unwrap();
    let body = ghosts_i2p_protocol::i2np::length_frame(&[0x5a; 3000]).unwrap();
    let message = Message::new(Kind::Garlic, ID, Timestamp::from_millis(150_000), &body).unwrap();
    let delivery = Delivery::Tunnel(target(55));
    let cells = pack(delivery, &message).unwrap();
    assert_eq!(cells.len(), 4);
    let mut endpoint = Endpoint::new(4, 4096).unwrap();
    let mut complete = None;
    for packed in cells.into_iter().rev() {
        let (router, payload) = packed.prepare(&mut path, t(3)).unwrap();
        assert_eq!(router, target(1).router);
        assert_eq!(payload[..4], [0, 0, 0, 1]);
        let mut cell: Cell = payload[4..].try_into().unwrap();
        for layer in &layers {
            layer.encrypt(&mut cell);
        }
        for fragment in unpack(&cell).unwrap() {
            complete = endpoint.push(fragment, t(4), WALL).unwrap();
        }
    }
    let got = complete.unwrap();
    assert!(got.delivery == delivery);
    assert_eq!(got.message().payload(), body);
    assert_eq!(endpoint.buffered(), 0);
}

use crate::pool::{Peer, Pool};
use ghosts_i2p_netdb::{
    profiles::{Event, Profiles},
    selection::Candidate,
};
fn peers() -> [Peer; 1] {
    [Peer {
        candidate: Candidate {
            peer: target(1).router,
            observed: [192, 0, 2, 1].into(),
        },
        key: private(1).public_key(),
    }]
}
#[test]
fn pool_failed_replacement_preserves_active_then_rotates() {
    let mut pool = Pool::new(target(10).router, 1, 1).unwrap();
    let mut profiles = Profiles::new(2).unwrap();
    let issue = |pool: &mut Pool, profiles: &mut Profiles, s| {
        pool.tick(profiles, &peers(), target(99), WALL, t(s))
            .unwrap()
    };
    let first = issue(&mut pool, &mut profiles, 0).unwrap();
    assert_eq!(first.first, target(1).router);
    let (data, _) = transit(first.payload, 1, 0, first.reply);
    let other = MessageId::new(first.reply.value() ^ 1);
    assert_eq!(
        pool.finish(&reply(&data, other), WALL, t(1)),
        Err(Error::Reply)
    );
    assert_eq!(pool.pending(), 1);
    pool.finish(&reply(&data, first.reply), WALL, t(1)).unwrap();
    assert_eq!(
        pool.finish(&reply(&data, first.reply), WALL, t(1)),
        Err(Error::Reply)
    );
    assert!(issue(&mut pool, &mut profiles, 539).is_none());
    let bad = issue(&mut pool, &mut profiles, 540).unwrap();
    let (data, _) = transit(bad.payload, 1, 10, bad.reply);
    assert_eq!(
        pool.finish(&reply(&data, bad.reply), WALL, t(541)),
        Err(Error::Rejected)
    );
    assert_eq!(pool.active(), 1);
    assert!(issue(&mut pool, &mut profiles, 549).is_none());
    let good = issue(&mut pool, &mut profiles, 550).unwrap();
    let (data, _) = transit(good.payload, 1, 0, good.reply);
    pool.finish(&reply(&data, good.reply), WALL, t(551))
        .unwrap();
    pool.drain();
    pool.advance(t(600)).unwrap();
    assert_eq!(pool.active(), 1);
    assert!(issue(&mut pool, &mut profiles, 1100).is_none());
    pool.advance(t(1150)).unwrap();
    assert_eq!(pool.active(), 0);
    assert_eq!(pool.advance(t(1149)), Err(Error::Time));
}
#[test]
fn pool_cooldown_stagger_timeout_and_shutdown() {
    let mut pool = Pool::new(target(10).router, 16, 1).unwrap();
    let mut profiles = Profiles::new(2).unwrap();
    profiles
        .observe(target(1).router, Event::Declined, t(0))
        .unwrap();
    assert_eq!(
        pool.tick(&mut profiles, &peers(), target(99), WALL, t(0))
            .err(),
        Some(Error::Route)
    );
    for sec in [330, 340, 350] {
        assert!(
            pool.tick(&mut profiles, &peers(), target(99), WALL, t(sec))
                .unwrap()
                .is_some()
        );
        assert!(
            pool.tick(&mut profiles, &peers(), target(99), WALL, t(sec))
                .unwrap()
                .is_none()
        );
    }
    assert_eq!(pool.pending(), 3);
    pool.advance(t(360)).unwrap();
    assert_eq!(pool.pending(), 2);
    pool.shutdown();
    assert_eq!(pool.pending(), 0);
    assert!(
        pool.tick(&mut profiles, &peers(), target(99), WALL, t(400))
            .unwrap()
            .is_none()
    );
}

#[test]
fn lookup_to_outbound_cell_to_synthetic_endpoint() {
    use crate::data::{Delivery, endpoint::Endpoint, unpack};
    use ghosts_i2p_core::wire::Hash32;
    use ghosts_i2p_netdb::{
        requests::{Requests, Step},
        store::Key,
    };
    use ghosts_i2p_protocol::i2np::{LookupKind, Payload};
    let local = target(10).router;
    let mut pool = Pool::new(local, 1, 1).unwrap();
    let mut profiles = Profiles::new(2).unwrap();
    let mut q = Requests::new(local, 1).unwrap();
    let key = Hash32::filled(33);
    let ticket = q
        .start(Key::Router(key), &[target(2).router], t(0))
        .unwrap();
    let Step::Send(a) = q.step(ticket, t(0)).unwrap() else {
        panic!()
    };
    assert_eq!(
        pool.lookup(&mut q, a, target(99), WALL, t(0)).err(),
        Some(Error::Route)
    );
    let req = pool
        .tick(&mut profiles, &peers(), target(99), WALL, t(0))
        .unwrap()
        .unwrap();
    let (data, layers) = transit(req.payload, 1, 0, req.reply);
    pool.finish(&reply(&data, req.reply), WALL, t(0)).unwrap();
    let (first, wire) = pool.lookup(&mut q, a, target(99), WALL, t(1)).unwrap();
    assert_eq!(first, target(1).router);
    let mut cell: Cell = wire[4..].try_into().unwrap();
    layers[0].encrypt(&mut cell);
    let mut ep = Endpoint::new(1, 4096).unwrap();
    let full = ep
        .push(unpack(&cell).unwrap().remove(0), t(1), WALL)
        .unwrap()
        .unwrap();
    assert!(full.delivery == Delivery::Router(a.peer()));
    let Payload::Lookup(lookup) = full.message().decode(WALL).unwrap() else {
        panic!()
    };
    assert_eq!(lookup.kind, LookupKind::RouterInfo);
    assert_eq!(lookup.key, key);
    assert_eq!(lookup.from, target(99).router);
    assert_eq!(lookup.tunnel, Some(target(99).tunnel));
    assert_eq!(
        pool.lookup(&mut q, a, target(99), WALL, t(1)).err(),
        Some(Error::Reply)
    );
}

#[test]
fn endpoint_reply_credential_matches_relay_endpoint() {
    use crate::transit::{Policy, Registry};
    let width = 1u8;
    let reply = target(99);
    let (pending, data) = Outbound::new(route(width), reply)
        .unwrap()
        .request(ID, WALL, t(1))
        .unwrap();
    let (tag, key) = pending.reply_credential().unwrap();
    let policy = Policy {
        enabled: true,
        tunnels: 8,
        per_peer: 4,
        bytes_per_second: 1_000_000,
        peer_bytes_per_second: 1_000_000,
        burst: 65536,
        cells_per_tunnel: 256,
    };
    let mut registry = Registry::new(target(width).router, policy, t(1)).unwrap();
    let action = relay_short_build(
        &data,
        &private(width),
        &target(width).router,
        WALL,
        t(2),
        target(7).router,
        Some(&mut registry),
    )
    .unwrap();
    let RelayAction::Reply {
        to,
        tunnel,
        id,
        garlic_tag,
        garlic_key,
        ..
    } = action
    else {
        panic!("endpoint must produce a reply action");
    };
    assert_eq!(to, reply.router);
    assert_eq!(tunnel, reply.tunnel);
    assert_eq!(id, ID);
    assert_eq!(garlic_tag, tag);
    assert_eq!(garlic_key, key);
    assert!(pending.reply_credential().is_some());
}

#[test]
fn pool_applies_hop_variance_within_configured_bounds() {
    let broad_peers: Vec<_> = (1..=4)
        .map(|i| Peer {
            candidate: Candidate {
                peer: target(i).router,
                observed: [192, 0, i, 1].into(),
            },
            key: private(i).public_key(),
        })
        .collect();
    let mut pool = Pool::new_configured(target(10).router, 16, 3, 1, 0, 0).unwrap();
    let mut profiles = Profiles::new(5).unwrap();
    let mut seen = [false; 5];
    for step in 0..64u64 {
        let now = t(step * 31);
        let request = pool
            .tick(&mut profiles, &broad_peers, target(99), WALL, now)
            .unwrap()
            .expect("build turn");
        let statuses = pool.pending_statuses(now);
        assert_eq!(statuses.len(), 1);
        let hops = statuses[0].hops;
        assert!((2..=4).contains(&hops), "unexpected hops {hops}");
        assert_eq!(statuses[0].latency_ms, None);
        seen[hops] = true;
        let _ = request;
    }
    assert!(seen[2] && seen[3] && seen[4]);
    assert_eq!(
        Pool::new_configured(target(10).router, 1, 1, 1, 0, 0).err(),
        Some(Error::Route)
    );
}

#[test]
fn pool_latency_filter_tracks_measured_build_latency() {
    use crate::data::{Delivery, pack};
    use ghosts_i2p_protocol::i2np::Message;
    fn data_pack() -> Vec<crate::data::Packed> {
        let message = Message::new(
            Kind::Data,
            MessageId::new(7),
            Timestamp::from_millis(180_000),
            b"latency",
        )
        .unwrap();
        pack(Delivery::Router(target(55).router), &message).unwrap()
    }
    let mut profiles = Profiles::new(2).unwrap();
    let mut build = |pool: &mut Pool, at: u64| {
        let request = pool
            .tick(&mut profiles, &peers(), target(99), WALL, t(at))
            .unwrap()
            .unwrap();
        let (data, _) = transit(request.payload, 1, 0, request.reply);
        pool.finish(&reply(&data, request.reply), WALL, t(at + 1))
            .unwrap();
    };
    let mut fitting = Pool::new_configured(target(10).router, 1, 1, 0, 1000, 1000).unwrap();
    build(&mut fitting, 0);
    assert_eq!(fitting.active_statuses(t(2))[0].latency_ms, Some(1000));
    let now = t(2);
    let prepared = fitting.prepare(data_pack(), now).unwrap();
    assert_eq!(prepared[0].0, target(1).router);
    fitting.prepare(data_pack(), now).unwrap();

    let mut too_fast = Pool::new_configured(target(10).router, 1, 1, 0, 1001, 0).unwrap();
    build(&mut too_fast, 0);
    assert_eq!(
        too_fast.prepare(data_pack(), t(2)).err(),
        Some(Error::Route)
    );
    let mut too_slow = Pool::new_configured(target(10).router, 1, 1, 0, 0, 999).unwrap();
    build(&mut too_slow, 0);
    assert_eq!(
        too_slow.prepare(data_pack(), t(2)).err(),
        Some(Error::Route)
    );
    assert_eq!(
        Pool::new_configured(target(10).router, 1, 1, 0, 20, 10).err(),
        Some(Error::Route)
    );
}
