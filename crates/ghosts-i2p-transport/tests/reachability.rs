use ghosts_i2p_core::{time::Monotonic, wire::RouterHash};
use ghosts_i2p_transport::ssu2::reachability::*;
use std::net::SocketAddr;

fn t(s: u64) -> Monotonic {
    Monotonic::from_micros(s * 1_000_000)
}
fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}
fn peer(n: u8) -> RouterHash {
    RouterHash::from_bytes([n; 32])
}

#[test]
fn relay_tokens_peer_tests_and_reachability_are_bounded() {
    let mut relays = RelayTable::new();
    let tag = relays
        .reserve(peer(1), addr("192.0.2.1:1234"), t(0))
        .unwrap();
    assert_ne!(tag, 0);
    assert_eq!(
        relays.resolve(tag, t(1)),
        Some((peer(1), addr("192.0.2.1:1234")))
    );
    assert_eq!(relays.resolve(tag, t(601)), None);
    assert!(relays.reserve(peer(1), addr("192.0.2.1:0"), t(0)).is_err());

    let mut tokens = TokenTable::new();
    let token = tokens.issue(addr("192.0.2.1:1234"), t(0)).unwrap();
    assert_ne!(token, [0; 8]);
    assert_eq!(
        tokens.accept(token, addr("192.0.2.2:1234"), t(1)),
        Err(Error::WrongAddress)
    );
    tokens.accept(token, addr("192.0.2.1:1234"), t(1)).unwrap();
    assert_eq!(
        tokens.accept(token, addr("192.0.2.1:1234"), t(10)),
        Err(Error::InvalidTag)
    );

    let mut tests = PeerTests::new();
    let nonce = tests
        .begin(peer(3), addr("192.0.2.3:5000"), 1, t(0))
        .unwrap();
    assert_eq!(
        tests.answer(nonce, peer(4), addr("192.0.2.4:5000"), 2, t(1)),
        Err(Error::WrongPeer)
    );
    assert_eq!(
        tests.answer(nonce, peer(3), addr("192.0.2.9:5000"), 2, t(1)),
        Err(Error::WrongAddress)
    );
    assert_eq!(
        tests.answer(nonce, peer(3), addr("192.0.2.3:6000"), 2, t(1)),
        Ok(1)
    );
    assert_eq!(
        tests.answer(nonce, peer(3), addr("192.0.2.3:6000"), 2, t(2)),
        Err(Error::UnknownNonce)
    );
    let expired = tests
        .begin(peer(3), addr("192.0.2.3:5000"), 1, t(3))
        .unwrap();
    assert_eq!(tests.expire(t(64)), 1);
    assert_eq!(
        tests.answer(expired, peer(3), addr("192.0.2.3:5000"), 2, t(65)),
        Err(Error::UnknownNonce)
    );

    let mut reach = Reachability::new();
    assert_eq!(reach.status(false), ReachStatus::Unknown);
    reach.record_test(false, true, t(0)).unwrap();
    assert_eq!(reach.status(false), ReachStatus::Reachable);
    assert_eq!(reach.status(true), ReachStatus::Unknown);
    reach.record_test(false, false, t(1)).unwrap();
    assert_eq!(reach.status(false), ReachStatus::Firewalled);
    assert_eq!(reach.last_test(), Some((false, t(1))));
    assert_eq!(reach.record_test(false, true, t(0)), Err(Error::Time));
    assert!(Reachability::accept_unsolicited_len(48, false));
    assert!(Reachability::accept_unsolicited_len(48, true));
    assert!(!Reachability::accept_unsolicited_len(100, false));
    assert!(Reachability::accept_unsolicited_len(100, true));
}
