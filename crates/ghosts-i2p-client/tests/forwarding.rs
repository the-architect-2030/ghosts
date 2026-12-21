use ghosts_i2p_client::{
    tcp_tunnel::{Error as TcpError, ForwardConfig, Target as TcpTarget, TcpForwarder},
    udp_tunnel::{Error as UdpError, Incoming, Listener, Outgoing, UdpForwarder},
};
use ghosts_i2p_core::{time::Monotonic, wire::DestinationHash};
use std::net::SocketAddr;

fn dest(n: u8) -> DestinationHash {
    DestinationHash::from_bytes([n; 32])
}
fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}
fn t(s: u64) -> Monotonic {
    Monotonic::from_micros(s * 1_000_000)
}

#[test]
fn tcp_tunnel_acl_quotas_idle_and_shutdown() {
    let mut f = TcpForwarder::new(4).unwrap();
    let dst = dest(1);
    let config = ForwardConfig {
        name: "client".into(),
        listen: addr("127.0.0.1:9000"),
        target: TcpTarget::Destination {
            hash: dst,
            port: 80,
        },
        max_connections: 2,
        allowed_peers: Some(vec![dst]),
    };
    let id = f.register(config.clone()).unwrap();
    assert_eq!(
        f.register(ForwardConfig {
            name: "other".into(),
            listen: addr("127.0.0.1:9000"),
            target: TcpTarget::Local(addr("127.0.0.1:8080")),
            max_connections: 1,
            allowed_peers: None,
        }),
        Err(TcpError::Duplicate)
    );
    assert_eq!(f.open(id, Some(dest(2)), t(0)), Err(TcpError::Forbidden));
    let c1 = f.open(id, Some(dst), t(0)).unwrap();
    let c2 = f.open(id, Some(dst), t(0)).unwrap();
    assert_eq!(f.open(id, Some(dst), t(0)), Err(TcpError::Quota));
    f.touch(c1, t(10)).unwrap();
    // Idle expiry removes the untouched connection but preserves touched c1.
    assert_eq!(f.expire(t(601)), 1);
    assert_eq!(f.connections(), 1);
    assert!(f.close(c1));
    assert!(!f.close(c2));
    assert!(f.remove(id));
    assert_eq!(f.open(id, Some(dst), t(602)), Err(TcpError::Unknown));
    f.shutdown();
    assert_eq!(f.register(config), Err(TcpError::Closed));
}

#[test]
fn udp_tunnel_flow_routing_limits_and_reply_isolation() {
    let mut u = UdpForwarder::new();
    let dst = dest(3);
    let id = u
        .add_listener(Listener {
            local: addr("127.0.0.1:5353"),
            target: dst,
            target_port: 53,
        })
        .unwrap();
    assert_eq!(
        u.add_listener(Listener {
            local: addr("127.0.0.1:5353"),
            target: dst,
            target_port: 53,
        }),
        Err(UdpError::Duplicate)
    );
    let client = addr("127.0.0.1:40000");
    let Outgoing {
        destination,
        from_port,
        to_port,
        payload,
    } = u.send(id, client, b"query", t(1)).unwrap();
    assert_eq!(destination, dst);
    assert_eq!(from_port, 5353);
    assert_eq!(to_port, 53);
    assert_eq!(payload, b"query");
    assert_eq!(u.flows(), 1);
    // Replies only match the live listener destination/port.
    assert_eq!(u.receive(&dest(4), 5353, b"bad", t(2)), Ok(None));
    let Some(Incoming {
        client: got,
        payload,
    }) = u.receive(&dst, 5353, b"reply", t(2)).unwrap()
    else {
        panic!()
    };
    assert_eq!(got, client);
    assert_eq!(payload, b"reply");
    // Flow expires after idle timeout; listeners are removed explicitly.
    assert_eq!(u.expire(t(62)), 1);
    assert_eq!(u.receive(&dst, 5353, b"late", t(62)), Ok(None));
    // Oversized datagrams are rejected.
    assert_eq!(
        u.send(id, client, &vec![0; 32769], t(63)),
        Err(UdpError::TooLarge)
    );
    assert!(u.remove_listener(id));
    assert_eq!(u.send(id, client, b"x", t(64)), Err(UdpError::Unknown));
    u.shutdown();
    assert_eq!(u.send(id, client, b"x", t(65)), Err(UdpError::Closed));
}
