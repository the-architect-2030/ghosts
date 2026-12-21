use ghosts_i2p_client::torrent::{
    AnnounceEvent, Bencode, Error, TrackerRequest, bencode_encode, parse_tracker_response,
};
use ghosts_i2p_client::torrent_tracker::*;
use std::collections::BTreeMap;

fn dict(items: Vec<(&[u8], Bencode)>) -> Bencode {
    Bencode::Dict(
        items
            .into_iter()
            .map(|(k, v)| (k.to_vec(), v))
            .collect::<BTreeMap<_, _>>(),
    )
}
fn body() -> Vec<u8> {
    bencode_encode(&dict(vec![
        (b"interval", Bencode::Int(900)),
        (b"complete", Bencode::Int(4)),
        (b"incomplete", Bencode::Int(1)),
        (b"peers", Bencode::Bytes(vec![0x55; 64])),
    ]))
    .unwrap()
}
fn request() -> TrackerRequest<'static> {
    TrackerRequest {
        info_hash: [0x12; 20],
        peer_id: "-GH0001-123456789012",
        uploaded: 1,
        downloaded: 2,
        left: 3,
        event: AnnounceEvent::Started,
        ip: None,
        port: 6881,
        num_want: Some(25),
    }
}

#[test]
fn tracker_http_request_building_and_rejections() {
    let built = build_tracker_http_request("http://tracker.i2p/announce", &request()).unwrap();
    assert_eq!(built.host, "tracker.i2p");
    assert_eq!(built.host_header, "tracker.i2p");
    assert_eq!(built.port, 80);
    assert!(built.target.starts_with("/announce?info_hash=%12%12"));
    let raw = String::from_utf8(built.raw).unwrap();
    assert!(raw.starts_with(&format!("GET {} HTTP/1.1\r\n", built.target)));
    assert!(raw.contains("Host: tracker.i2p\r\n"));
    assert!(raw.contains("User-Agent: ghosts-i2p-torrents\r\n"));
    assert!(raw.ends_with("\r\n\r\n"));

    let with_port =
        build_tracker_http_request("http://tracker.i2p:7070/sub/announce?x=1", &request()).unwrap();
    assert_eq!(with_port.host, "tracker.i2p");
    assert_eq!(with_port.host_header, "tracker.i2p:7070");
    assert_eq!(with_port.port, 7070);
    assert!(with_port.target.starts_with("/sub/announce?x=1&info_hash="));

    let root = build_tracker_http_request("http://tracker.i2p", &request()).unwrap();
    assert!(root.target.starts_with("/?info_hash="));
    assert!(
        String::from_utf8(root.raw)
            .unwrap()
            .starts_with("GET /?info_hash=")
    );

    let user = build_tracker_http_request("http://user@tracker.i2p/announce", &request()).unwrap();
    assert_eq!(user.host, "tracker.i2p");
    assert_eq!(user.host_header, "tracker.i2p");

    for bad in [
        "https://tracker.i2p/announce",
        "udp://tracker.i2p:6969/announce",
        "http://tracker.i2p:0/announce",
        "http://tracker.i2p:99999/announce",
        "http://tracker.i2p:bad/announce",
    ] {
        assert_eq!(
            build_tracker_http_request(bad, &request()).unwrap_err(),
            Error::Tracker,
            "accepted {bad}"
        );
    }
}

#[test]
fn tracker_http_response_length_chunked_close_and_errors() {
    let payload = body();
    let header = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n",
        payload.len()
    );
    let partial = [header.as_bytes(), &payload[..4]].concat();
    assert_eq!(parse_tracker_http_response(&partial, false).unwrap(), None);
    assert_eq!(
        parse_tracker_http_response(&partial, true).err(),
        Some(Error::Tracker)
    );
    let full = [header.as_bytes(), &payload].concat();
    let parsed = parse_tracker_http_response(&full, false).unwrap().unwrap();
    assert_eq!(parsed.interval_ms, 900_000);
    assert_eq!(parsed.peers, vec![[0x55; 32], [0x55; 32]]);
    // Trailing bytes beyond Content-Length are ignored by framing.
    let with_trailing = [full.as_slice(), b"extra"].concat();
    assert_eq!(
        parse_tracker_http_response(&with_trailing, false)
            .unwrap()
            .unwrap()
            .complete,
        4
    );

    let chunked = format!(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n",
        payload.len()
    );
    let first = [chunked.as_bytes(), &payload[..3]].concat();
    assert_eq!(parse_tracker_http_response(&first, false).unwrap(), None);
    let complete = [chunked.as_bytes(), &payload, b"\r\n0\r\n\r\n"].concat();
    let parsed = parse_tracker_http_response(&complete, false)
        .unwrap()
        .unwrap();
    assert_eq!(parsed.peers.len(), 2);
    let truncated = format!(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n",
        payload.len() + 10
    );
    let truncated = [truncated.as_bytes(), &payload].concat();
    assert_eq!(
        parse_tracker_http_response(&truncated, true).err(),
        Some(Error::Tracker)
    );

    let close_body = [b"HTTP/1.1 200 OK\r\n\r\n".as_slice(), &payload].concat();
    assert_eq!(
        parse_tracker_http_response(&close_body, false).unwrap(),
        None
    );
    let parsed = parse_tracker_http_response(&close_body, true)
        .unwrap()
        .unwrap();
    assert_eq!(parsed.incomplete, 1);

    assert_eq!(
        parse_tracker_http_response(b"HTTP/1.1 200 OK\r\nContent-Le", false).unwrap(),
        None
    );
    let not_found = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
    assert_eq!(
        parse_tracker_http_response(not_found, false).err(),
        Some(Error::Tracker)
    );
    let huge = b"HTTP/1.1 200 OK\r\nContent-Length: 99999999\r\n\r\n";
    assert_eq!(
        parse_tracker_http_response(huge, false).err(),
        Some(Error::Limit)
    );
    let malformed_body = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nxxxx";
    assert_eq!(
        parse_tracker_http_response(malformed_body, false).err(),
        Some(Error::Bencode)
    );
    // Direct torrent parser remains compatible with the extracted payload.
    assert_eq!(parse_tracker_response(&payload).unwrap().complete, 4);
}
