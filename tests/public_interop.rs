#![cfg(target_os = "linux")]
//! Opt-in authorized public-network interoperability probe.
//!
//! Never contacts the public network unless `GHOSTS_I2P_RUN_PUBLIC_TESTS=1`.
//! It resumes an existing preseeded live store and probes:
//! - public peer/tunnel establishment (NTCP2 and optional SSU2),
//! - local LeaseSet publication to closest floodfills and optional remote
//!   floodfill lookup/storage verification,
//! - LeaseSet lookup plus fresh ratchet NS/streaming HTTP exchange to a target
//!   such as `stats.i2p` (pass its `.b32.i2p` name or a hosts file entry).
//!
//! Required environment:
//! - `GHOSTS_I2P_PUBLIC_STORE=/abs/path/to/preseeded-live-store`
//! - `GHOSTS_I2P_PUBLIC_LISTEN=0.0.0.0:4567`
//! - `GHOSTS_I2P_PUBLIC_ADVERTISE=PUBLIC_IP:4567`
//!
//! Optional:
//! - `GHOSTS_I2P_PUBLIC_SSU2_LISTEN`, `GHOSTS_I2P_PUBLIC_SSU2_ADVERTISE`
//! - `GHOSTS_I2P_PUBLIC_HOSTS=/abs/hosts.txt` (trusted `name=base64` entries)
//! - `GHOSTS_I2P_PUBLIC_TARGET=stats.i2p` (default) or a `.b32.i2p` name
//! - `GHOSTS_I2P_PUBLIC_HTTP_HOST` (defaults to target), `GHOSTS_I2P_PUBLIC_HTTP_PATH=/`
//! - `GHOSTS_I2P_PUBLIC_TIMEOUT_SECS=180`, `GHOSTS_I2P_PUBLIC_MIN_PEERS=4`
//! - `GHOSTS_I2P_PUBLIC_REQUIRE_SSU2=1`
//! - `GHOSTS_I2P_PUBLIC_VERIFY_FLOODFILL=1`
use ghosts_i2p::live::{LiveNode, LiveSettings};
use ghosts_i2p_core::{
    config::RouterConfig,
    storage::DataDir,
    time::{Clock, SystemClock},
};
use ghosts_i2p_destination::streaming::State as StreamState;
use std::{
    net::SocketAddr,
    path::Path,
    time::{Duration, Instant},
};

fn required_env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is required for the public probe"))
}

fn optional_duration(name: &str, default: Duration) -> Duration {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .map(Duration::from_secs)
        .unwrap_or(default)
}

#[test]
fn public_network_destination_streaming_and_ssu2_probe() {
    if std::env::var_os("GHOSTS_I2P_RUN_PUBLIC_TESTS").is_none() {
        return;
    }
    let store = required_env("GHOSTS_I2P_PUBLIC_STORE");
    let listen: SocketAddr = required_env("GHOSTS_I2P_PUBLIC_LISTEN").parse().unwrap();
    let advertised: SocketAddr = required_env("GHOSTS_I2P_PUBLIC_ADVERTISE").parse().unwrap();
    let ssu2_listen = std::env::var("GHOSTS_I2P_PUBLIC_SSU2_LISTEN")
        .ok()
        .map(|value| value.parse::<SocketAddr>().unwrap());
    let ssu2_advertised = std::env::var("GHOSTS_I2P_PUBLIC_SSU2_ADVERTISE")
        .ok()
        .map(|value| value.parse::<SocketAddr>().unwrap());
    let timeout = optional_duration("GHOSTS_I2P_PUBLIC_TIMEOUT_SECS", Duration::from_secs(180));
    let min_peers = std::env::var("GHOSTS_I2P_PUBLIC_MIN_PEERS")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(4);
    let config = RouterConfig {
        network_id: 2,
        ..RouterConfig::default()
    };
    let router = ghosts_i2p::router::Router::resume(
        DataDir::open(Path::new(&store)).unwrap(),
        &config,
        SystemClock::default().wall().unwrap(),
    )
    .unwrap();
    let mut node = LiveNode::new(
        router,
        &config,
        LiveSettings {
            listen,
            advertised: Some(advertised),
            ssu2_listen,
            ssu2_advertised,
            tunnel_quantity: 3,
            tunnel_hops: 2,
            inbound_hops: 2,
            inbound_quantity: 3,
            accept_transit: true,
            auto_dial: 16,
            ..LiveSettings::default()
        },
        None,
    )
    .unwrap();
    if let Ok(hosts) = std::env::var("GHOSTS_I2P_PUBLIC_HOSTS") {
        node.load_hosts_file(Path::new(&hosts)).unwrap();
    }
    let deadline = Instant::now() + timeout;
    let mut next_dial = Instant::now();
    loop {
        node.poll_once(Duration::from_millis(20)).unwrap();
        if Instant::now() >= next_dial {
            let _ = node.connect_known_peers(16);
            next_dial = Instant::now() + Duration::from_secs(2);
        }
        let peers = node.established_peers().len();
        let ssu2_peers = node.ssu2_established_peers().len();
        if peers >= min_peers && node.tunnel_active() > 0 && node.inbound_tunnel_count() > 0 {
            assert!(
                std::env::var("GHOSTS_I2P_PUBLIC_REQUIRE_SSU2")
                    .ok()
                    .as_deref()
                    != Some("1")
                    || ssu2_peers > 0,
                "SSU2 peer required but none established"
            );
            break;
        }
        assert!(
            Instant::now() < deadline,
            "public probe timed out: peers={peers} ssu2_peers={ssu2_peers} outbound={} inbound={}",
            node.tunnel_active(),
            node.inbound_tunnel_count()
        );
    }
    let local = node.ensure_local_destination().unwrap();
    // Exercise closest-floodfill publication through active outbound tunnels.
    let sent = node.publish_local_leaseset(local, &[]).unwrap();
    assert!(sent > 0, "local LeaseSet did not reach a floodfill");

    if std::env::var("GHOSTS_I2P_PUBLIC_VERIFY_FLOODFILL")
        .ok()
        .as_deref()
        == Some("1")
    {
        let mut next_lookup = Instant::now();
        loop {
            node.poll_once(Duration::from_millis(20)).unwrap();
            if Instant::now() >= next_lookup && node.get_leaseset(local).unwrap().is_none() {
                let _ = node.lookup_leaseset(local);
                next_lookup = Instant::now() + Duration::from_secs(3);
            }
            if node.get_leaseset(local).unwrap().is_some() {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "remote floodfill LeaseSet lookup did not return the published LeaseSet"
            );
        }
    }

    let target_name =
        std::env::var("GHOSTS_I2P_PUBLIC_TARGET").unwrap_or_else(|_| "stats.i2p".to_owned());
    let destination = node
        .address_book_mut()
        .resolve(&target_name)
        .ok()
        .flatten()
        .unwrap_or_else(|| panic!("target {target_name} has no b32/hosts resolution"));
    let target = ghosts_i2p_core::wire::Hash32::from_bytes(*destination.as_bytes());
    let mut next_lookup = Instant::now();
    loop {
        node.poll_once(Duration::from_millis(20)).unwrap();
        if Instant::now() >= next_lookup && !node.remote_leaseset_ready(target) {
            let _ = node.lookup_leaseset_for(local, target);
            next_lookup = Instant::now() + Duration::from_secs(3);
        }
        if node.remote_leaseset_ready(target) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "remote LeaseSet lookup timed out for {target_name}"
        );
    }
    let stream = node.stream_connect(local, target).unwrap();
    loop {
        node.poll_once(Duration::from_millis(20)).unwrap();
        if node.stream_state(stream) == Some(StreamState::Established) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "fresh ratchet NS/stream handshake timed out (pending attempts={:?})",
            node.destination_handshake_attempts(local, target)
        );
    }
    let http_host =
        std::env::var("GHOSTS_I2P_PUBLIC_HTTP_HOST").unwrap_or_else(|_| target_name.clone());
    let path = std::env::var("GHOSTS_I2P_PUBLIC_HTTP_PATH").unwrap_or_else(|_| "/".to_owned());
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {http_host}\r\nUser-Agent: ghosts-i2p-public-probe\r\nConnection: close\r\n\r\n"
    );
    node.stream_write(stream, request.as_bytes()).unwrap();
    let mut response = Vec::new();
    loop {
        node.poll_once(Duration::from_millis(20)).unwrap();
        response.extend_from_slice(&node.stream_read(stream).unwrap());
        if response.len() > 2 * 1024 * 1024 {
            panic!("public HTTP probe response exceeded 2 MiB");
        }
        if !response.is_empty() && node.stream_state(stream) != Some(StreamState::Established) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "public streaming HTTP response timed out; received={} bytes",
            response.len()
        );
    }
    let head = String::from_utf8_lossy(&response[..response.len().min(64)]);
    assert!(
        head.starts_with("HTTP/1.1 200") || head.starts_with("HTTP/1.0 200"),
        "unexpected public HTTP response prefix: {head:?}"
    );
    node.shutdown();
}
