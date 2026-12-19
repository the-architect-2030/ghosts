use ghosts_client::{
    address_book::{AddressBook, Error as BookError},
    http_proxy::{
        Error as ProxyError, error_response, parse_proxy_request, parse_proxy_request_with_policy,
    },
    manager::{Error as ManagerError, Manager, ServiceKind, ServiceState},
    socks_proxy::*,
};
use ghosts_core::{
    encoding::{Limits, base64_encode, format_destination},
    http::HttpLimits,
    wire::DestinationHash,
};
use ghosts_protocol::identity::{KeyRole, PrivateKeys};

fn destination_b64() -> (String, DestinationHash) {
    let keys = PrivateKeys::generate(KeyRole::Destination).unwrap();
    let bytes = keys.identity().to_bytes();
    let mut out = vec![0u8; 1024];
    let n = base64_encode(
        &bytes,
        &mut out,
        Limits {
            input: bytes.len(),
            output: 1024,
        },
    )
    .unwrap();
    out.truncate(n);
    (
        String::from_utf8(out).unwrap(),
        DestinationHash::from_bytes(*keys.identity().ident_hash().as_bytes()),
    )
}

#[test]
fn address_book_resolution_subscriptions_and_conflicts() {
    let (dest, hash) = destination_b64();
    let (other, other_hash) = destination_b64();
    let mut book = AddressBook::new();
    book.insert_local("Example.I2P", &dest).unwrap();
    assert_eq!(book.resolve("example.i2p"), Ok(Some(hash)));
    assert_eq!(book.resolve("missing.i2p"), Ok(None));
    let mut b32 = [0u8; 60];
    let n = format_destination(
        &hash,
        &mut b32,
        Limits {
            input: 32,
            output: 60,
        },
    )
    .unwrap();
    assert_eq!(n, 60);
    let name = std::str::from_utf8(&b32).unwrap();
    assert_eq!(book.resolve(name), Ok(Some(hash)));
    // Untrusted subscription cannot override a trusted local entry.
    let line = format!("example.i2p={other}\n");
    assert_eq!(book.load_text(&line, false), Err(BookError::Conflict));
    assert_eq!(book.resolve("example.i2p"), Ok(Some(hash)));
    // A new subscription name is accepted; duplicates conflict, identical are fine.
    let text = format!("sub.i2p={other}\nsub.i2p={other}\n");
    assert_eq!(book.load_text(&text, false), Ok(1));
    assert_eq!(book.resolve("sub.i2p"), Ok(Some(other_hash)));
    assert_eq!(book.resolve("not a host"), Err(BookError::InvalidName));
    assert!(book.load_text("bad..name.i2p=x\n", false).is_err());
    assert!(book.load_text("x.b32.i2p=x\n", false).is_err());
}

#[test]
fn address_book_decodes_direct_b33_blinded_names() {
    let mut public = [0x66u8; 32];
    public[0] = 0x58;
    let blinded = ghosts_crypto::blinding::BlindedPublicKey::new(public, 7, true).unwrap();
    let b33 = blinded.to_b33().unwrap();
    let name = format!("{b33}.b33.i2p");
    let book = AddressBook::new();
    assert_eq!(book.resolve_b33(&name), Ok(Some(blinded)));
    assert_eq!(book.resolve_b33("example.i2p"), Ok(None));
    assert_eq!(
        book.resolve_b33("short.b33.i2p"),
        Err(BookError::InvalidName)
    );
    let mut bad = b33;
    let first = bad.remove(0);
    bad.insert(0, if first == 'a' { 'b' } else { 'a' });
    assert!(book.resolve_b33(&format!("{bad}.b33.i2p")).is_err());
    assert_eq!(book.resolve_b33("not a host"), Err(BookError::InvalidName));
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "../../ghosts-core/tests/support/storage_fixture.rs"]
mod fixture;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn address_book_persistence_and_corruption() {
    use ghosts_core::storage::{DataDir, RecordKey};
    let tmp = fixture::Fixture::new();
    let mut dir = DataDir::create(tmp.path(), "book").unwrap();
    let (dest, hash) = destination_b64();
    let mut book = AddressBook::new();
    book.insert_local("local.i2p", &dest).unwrap();
    book.save(&mut dir).unwrap();
    let loaded = AddressBook::restore(&dir).unwrap();
    assert_eq!(loaded.resolve("local.i2p"), Ok(Some(hash)));
    let key = RecordKey::new("address-book").unwrap();
    let mut raw = dir.read_record(&key, 0x4101, 4 << 20).unwrap();
    *raw.last_mut().unwrap() ^= 1;
    dir.write_record(&key, 0x4101, &raw, 4 << 20).unwrap();
    assert!(AddressBook::restore(&dir).is_err());
}

#[test]
fn manager_service_lifecycle_and_teardown() {
    let (_, hash) = destination_b64();
    let mut m = Manager::new();
    assert_eq!(
        m.register("", ServiceKind::Sam, None),
        Err(ManagerError::InvalidName)
    );
    let id = m.register("sam", ServiceKind::Sam, Some(hash)).unwrap();
    assert_eq!(
        m.register("sam", ServiceKind::Sam, None),
        Err(ManagerError::DuplicateName)
    );
    assert_eq!(m.start(id), Ok(()));
    assert_eq!(m.start(id), Err(ManagerError::AlreadyRunning));
    assert_eq!(m.service(id).unwrap().state(), ServiceState::Running);
    assert_eq!(m.running(), 1);
    m.shutdown();
    assert!(m.is_closed());
    assert_eq!(m.running(), 0);
    assert_eq!(m.start(id), Err(ManagerError::Closed));
    assert_eq!(
        m.register("x", ServiceKind::Stream, None),
        Err(ManagerError::Closed)
    );
    for _ in 0..64 {
        if m.services().len() < 64 {
            // capacity check on a fresh manager
        }
    }
    let mut full = Manager::new();
    for i in 0..64 {
        full.register(&format!("s{i}"), ServiceKind::Stream, None)
            .unwrap();
    }
    assert_eq!(
        full.register("extra", ServiceKind::Stream, None),
        Err(ManagerError::Capacity)
    );
}

#[test]
fn socks_fixtures_and_i2p_only_policy() {
    assert_eq!(greeting(&[5]).unwrap(), None);
    assert_eq!(greeting(&[5, 1, 0]).unwrap(), Some([5, 0]));
    assert_eq!(greeting(&[5, 2, 2, 1]).unwrap(), Some([5, 0xff]));
    assert_eq!(greeting(&[4, 1, 0]).err(), Some(Error::Version));
    let req = [5, 1, 0, 3, 5, b'a', b'.', b'i', b'2', b'p', 0, 80];
    let parsed = parse_v5_request(&req).unwrap().unwrap();
    assert_eq!(parsed.host, "a.i2p");
    assert_eq!(parsed.port, 80);
    assert_eq!(require_i2p_host(&parsed), Ok("a.i2p".into()));
    let req_ip = [5, 1, 0, 1, 8, 8, 8, 8, 0, 80];
    let parsed = parse_v5_request(&req_ip).unwrap().unwrap();
    assert_eq!(require_i2p_host(&parsed), Err(Error::Policy));
    assert_eq!(
        parse_v5_request(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 80]).err(),
        Some(Error::Command)
    );
    assert_eq!(socks5_reply(0), [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    let v4 = [4, 1, 0, 80, 0, 0, 0, 1, 0, b'x', b'.', b'i', b'2', b'p', 0];
    let parsed = parse_v4_request(&v4).unwrap().unwrap();
    assert_eq!(parsed.host, "x.i2p");
    assert!(parsed.socks4);
    assert_eq!(socks4_reply(true), [0, 90, 0, 0, 0, 0, 0, 0]);
    // Edge matrix: method selection, malformed/incomplete frames and error reply codes.
    assert_eq!(greeting(&[5, 0]).err(), Some(Error::Auth));
    assert_eq!(
        greeting(&vec![5; MAX_MESSAGE + 1]).err(),
        Some(Error::TooLarge)
    );
    assert_eq!(greeting(&[5, 1, 2]).unwrap(), Some([5, 0xff]));
    assert_eq!(greeting(&[5, 2, 0, 0]).unwrap(), Some([5, 0]));
    assert_eq!(parse_v5_request(&[5]).unwrap(), None);
    assert_eq!(
        parse_v5_request(&[5, 1, 0, 3, 0, 0, 80]).err(),
        Some(Error::Address)
    );
    assert_eq!(
        parse_v5_request(&[5, 1, 1, 1, 0, 0, 0, 1, 0, 80]).err(),
        Some(Error::Malformed)
    );
    assert_eq!(
        parse_v5_request(&[5, 3, 0, 1, 0, 0, 0, 1, 0, 80]).err(),
        Some(Error::Command)
    );
    assert_eq!(
        parse_v5_request(&[5, 1, 0, 1, 0, 0, 0, 1, 0, 0]).err(),
        Some(Error::Address)
    );
    assert_eq!(parse_v4_request(&[4, 1, 0]).unwrap(), None);
    assert_eq!(
        parse_v4_request(&[4, 2, 0, 80, 1, 2, 3, 4, 0]).err(),
        Some(Error::Command)
    );
    assert_eq!(
        parse_v4_request(&[4, 1, 0, 0, 1, 2, 3, 4, 0]).err(),
        Some(Error::Address)
    );
    assert_eq!(
        parse_v4_request(&[4, 1, 0, 80, 0, 0, 0, 1, 0, 0]).err(),
        Some(Error::Address)
    );
    assert_eq!(
        require_i2p_host(&Request {
            host: "EXAMPLE.I2P".into(),
            port: 80,
            socks4: false,
        }),
        Ok("example.i2p".into())
    );
    assert_eq!(
        require_i2p_host(&Request {
            host: "a.i2p.evil".into(),
            port: 80,
            socks4: false,
        }),
        Err(Error::Policy)
    );
    assert_eq!(socks5_error_code(Error::Policy), 2);
    assert_eq!(socks5_error_code(Error::Command), 7);
    assert_eq!(socks5_error_code(Error::Address), 8);
    assert_eq!(socks5_error_code(Error::Malformed), 1);
    assert_eq!(socks5_error_reply(Error::Command)[1], 7);
    assert_eq!(socks4_reply(false), [0, 91, 0, 0, 0, 0, 0, 0]);
}

#[test]
fn http_proxy_targets_headers_and_errors() {
    let limits = HttpLimits::default();
    let absolute = b"GET http://example.i2p/path?q=1 HTTP/1.1\r\nHost: example.i2p\r\nProxy-Authorization: Basic secret\r\nX-Test: ok\r\n\r\n";
    let parsed = parse_proxy_request(absolute, &limits).unwrap().unwrap();
    assert_eq!(parsed.host, "example.i2p");
    assert_eq!(parsed.target, "/path?q=1");
    assert!(!parsed.connect);
    assert!(
        !parsed
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("proxy-authorization"))
    );
    assert!(parsed.headers.iter().any(|(k, _)| k == "X-Test"));
    let clearnet = b"GET http://example.com/path?q=1 HTTP/1.1\r\nHost: example.com\r\n\r\n";
    assert!(parse_proxy_request(clearnet, &limits).is_err());
    let outproxy = parse_proxy_request_with_policy(clearnet, &limits, true)
        .unwrap()
        .unwrap();
    assert!(!outproxy.i2p);
    assert_eq!(outproxy.host, "example.com");
    assert_eq!(outproxy.target, "/path?q=1");
    assert!(parsed.i2p);
    let connect = b"CONNECT img.b32.i2p:443 HTTP/1.1\r\nHost: img.b32.i2p:443\r\n\r\n";
    let parsed = parse_proxy_request(connect, &limits).unwrap().unwrap();
    assert!(parsed.connect);
    assert_eq!(parsed.port, 443);
    let origin = b"GET / HTTP/1.1\r\nHost: sub.i2p:8080\r\n\r\n";
    assert_eq!(
        parse_proxy_request(origin, &limits).unwrap().unwrap().port,
        8080
    );
    let clearnet = b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n";
    assert_eq!(
        parse_proxy_request(clearnet, &limits),
        Err(ProxyError::NonI2pTarget)
    );
    let duplicate_host = b"GET / HTTP/1.1\r\nHost: a.i2p\r\nHost: b.i2p\r\n\r\n";
    assert_eq!(
        parse_proxy_request(duplicate_host, &limits),
        Err(ProxyError::DuplicateHost)
    );
    let creds = b"GET http://u:p@a.i2p/ HTTP/1.1\r\nHost: a.i2p\r\n\r\n";
    assert_eq!(
        parse_proxy_request(creds, &limits),
        Err(ProxyError::CredentialInUrl)
    );
    let response = error_response(403, "<script>");
    let text = String::from_utf8(response).unwrap();
    assert!(text.starts_with("HTTP/1.1 403 Forbidden\r\n"));
    assert!(text.contains("&lt;script&gt;"));
    assert!(!text.contains("<script>"));
    assert_eq!(
        parse_proxy_request(b"GET / HTTP/1.1\r\nHost: a.i2p\r\n", &limits).unwrap(),
        None
    );
    // Edge matrix: Host mismatch, dynamic Connection tokens, invalid targets/schemes.
    let mismatch = b"GET http://a.i2p/path HTTP/1.1\r\nHost: b.i2p\r\n\r\n";
    assert_eq!(
        parse_proxy_request(mismatch, &limits),
        Err(ProxyError::HostMismatch)
    );
    let port_mismatch = b"GET http://a.i2p/path HTTP/1.1\r\nHost: a.i2p:8080\r\n\r\n";
    assert_eq!(
        parse_proxy_request(port_mismatch, &limits),
        Err(ProxyError::HostMismatch)
    );
    let connection_listed = b"GET http://a.i2p/path HTTP/1.1\r\nHost: a.i2p\r\nConnection: X-Hop, Keep-Alive\r\nX-Hop: secret\r\nX-Keep: keep\r\nKeep-Alive: timeout=5\r\n\r\n";
    let parsed = parse_proxy_request(connection_listed, &limits)
        .unwrap()
        .unwrap();
    assert!(!parsed.headers.iter().any(|(name, _)| name == "X-Hop"));
    assert!(!parsed.headers.iter().any(|(name, _)| name == "Keep-Alive"));
    assert!(parsed.headers.iter().any(|(name, _)| name == "X-Keep"));
    assert_eq!(
        parse_proxy_request(
            b"CONNECT a.i2p:443/path HTTP/1.1\r\nHost: a.i2p:443\r\n\r\n",
            &limits
        ),
        Err(ProxyError::InvalidHost)
    );
    assert_eq!(
        parse_proxy_request(
            b"CONNECT -bad.i2p:443 HTTP/1.1\r\nHost: -bad.i2p:443\r\n\r\n",
            &limits
        ),
        Err(ProxyError::NonI2pTarget)
    );
    assert_eq!(
        parse_proxy_request(
            b"GET https://a.i2p/ HTTP/1.1\r\nHost: a.i2p\r\n\r\n",
            &limits
        ),
        Err(ProxyError::NonI2pTarget)
    );
    assert_eq!(
        parse_proxy_request(
            b"GET http://a.i2p/path#frag HTTP/1.1\r\nHost: a.i2p\r\n\r\n",
            &limits
        ),
        Err(ProxyError::InvalidTarget)
    );
}
