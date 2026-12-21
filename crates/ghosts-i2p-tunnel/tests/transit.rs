use ghosts_i2p_core::{
    time::{Monotonic, Timestamp},
    wire::{MessageId, RouterHash, TunnelId},
};
use ghosts_i2p_protocol::i2np::{Format, Kind, Message, Payload, tunnel_data};
use ghosts_i2p_tunnel::{Error, config::Target, crypto::Layer, transit::*};
fn p(n: u8) -> RouterHash {
    RouterHash::from_bytes([n; 32])
}
fn t(sec: u64) -> Monotonic {
    Monotonic::from_micros(sec * 1_000_000)
}
fn registry(enabled: bool) -> Registry {
    Registry::new(
        p(1),
        Policy {
            enabled,
            tunnels: 2,
            per_peer: 1,
            bytes_per_second: 1028,
            peer_bytes_per_second: 1028,
            burst: 1028,
            cells_per_tunnel: 2,
        },
        t(0),
    )
    .unwrap()
}
fn add(r: &mut Registry, peer: u8, id: u32) -> Result<(), Error> {
    r.admit(
        p(peer),
        TunnelId::new(id),
        Target {
            router: p(4),
            tunnel: TunnelId::new(99),
        },
        Layer::generate().unwrap(),
        t(0),
    )
}
fn msg(payload: &[u8]) -> Message<'_> {
    Message::new(
        Kind::TunnelData,
        MessageId::new(2),
        Timestamp::from_millis(90_000),
        payload,
    )
    .unwrap()
}
const WALL: Timestamp = Timestamp::from_millis(1);
#[test]
fn disabled_counts_conflicts_and_drain() {
    assert_eq!(add(&mut registry(false), 2, 1), Err(Error::Rejected));
    let mut r = registry(true);
    for n in [0, 1, 4] {
        assert_eq!(add(&mut r, n, 1), Err(Error::Route));
    }
    add(&mut r, 2, 1).unwrap();
    assert_eq!(add(&mut r, 3, 1), Err(Error::Conflict));
    assert_eq!(add(&mut r, 2, 2), Err(Error::Capacity));
    add(&mut r, 3, 2).unwrap();
    assert_eq!(add(&mut r, 5, 3), Err(Error::Capacity));
    r.drain();
    assert_eq!(add(&mut r, 5, 3), Err(Error::Rejected));
    assert_eq!(r.expire(t(599)), Ok(0));
    assert_eq!(r.expire(t(600)), Ok(2));
    assert_eq!(r.expire(t(599)), Err(Error::Time));
    let policy = Policy {
        enabled: true,
        tunnels: 25_000,
        per_peer: 8,
        bytes_per_second: 1028,
        peer_bytes_per_second: 1028,
        burst: 1028,
        cells_per_tunnel: 41,
    };
    assert!(Registry::new(p(1), policy, t(0)).is_ok());
    let too_many_cells = Policy {
        enabled: true,
        tunnels: 25_000,
        per_peer: 8,
        bytes_per_second: 1028,
        peer_bytes_per_second: 1028,
        burst: 1028,
        cells_per_tunnel: 42,
    };
    assert_eq!(
        Registry::new(p(1), too_many_cells, t(0)).err(),
        Some(Error::Capacity)
    );
    let too_many_tunnels = Policy {
        enabled: true,
        tunnels: 25_001,
        per_peer: 8,
        bytes_per_second: 1028,
        peer_bytes_per_second: 1028,
        burst: 1028,
        cells_per_tunnel: 1,
    };
    assert_eq!(
        Registry::new(p(1), too_many_tunnels, t(0)).err(),
        Some(Error::Capacity)
    );
}
#[test]
fn binding_credits_replay_and_expiry() {
    let mut r = registry(true);
    add(&mut r, 2, 1).unwrap();
    let mut payload = tunnel_data(TunnelId::new(1), &[1; 1024]).unwrap();
    assert_eq!(
        r.forward(p(3), &msg(&payload), WALL, t(0)).err(),
        Some(Error::Route)
    );
    assert_eq!(
        r.forward(p(2), &msg(&payload[..1027]), WALL, t(0)).err(),
        Some(Error::Message)
    );
    let (next, bytes) = r.forward(p(2), &msg(&payload), WALL, t(0)).unwrap();
    assert_eq!(next, p(4));
    let out = Message::parse(Format::Full, &bytes).unwrap();
    assert_eq!(out.expires(), msg(&payload).expires());
    let Payload::TunnelData { tunnel, block } = out.decode(WALL).unwrap() else {
        panic!()
    };
    assert_eq!(tunnel.value(), 99);
    assert_ne!(block, &payload[4..]);
    payload[100] ^= 1;
    assert_eq!(
        r.forward(p(2), &msg(&payload), WALL, t(1)).err(),
        Some(Error::Replay)
    );
    payload[4] ^= 1;
    r.drain();
    r.forward(p(2), &msg(&payload), WALL, t(1)).unwrap();
    payload[4] ^= 2;
    assert_eq!(
        r.forward(p(2), &msg(&payload), WALL, t(2)).err(),
        Some(Error::Capacity)
    );
    assert_eq!(
        r.forward(p(2), &msg(&payload), WALL, t(600)).err(),
        Some(Error::Time)
    );
    r.shutdown();
    assert_eq!(
        r.forward(p(2), &msg(&payload), WALL, t(601)).err(),
        Some(Error::Route)
    );
}
#[test]
fn one_global_burst_is_shared_and_rejections_preserve_peer_credit() {
    let mut r = registry(true);
    add(&mut r, 2, 1).unwrap();
    add(&mut r, 3, 2).unwrap();
    let a = tunnel_data(TunnelId::new(1), &[4; 1024]).unwrap();
    let b = tunnel_data(TunnelId::new(2), &[5; 1024]).unwrap();
    r.forward(p(2), &msg(&a), WALL, t(0)).unwrap();
    assert_eq!(
        r.forward(p(3), &msg(&b), WALL, t(0)).err(),
        Some(Error::Capacity)
    );
    r.forward(p(3), &msg(&b), WALL, t(1)).unwrap();
}
