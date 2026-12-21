use ghosts_i2p_client::torrent_http::*;
use ghosts_i2p_client::torrent_rpc::TorrentRpcHandler;
use ghosts_i2p_core::http::{HttpLimits, Request as HttpRequest};
use std::fs;

fn parse(raw: &str) -> HttpRequest {
    let (request, _) = HttpRequest::parse(raw.as_bytes(), &HttpLimits::default())
        .unwrap()
        .unwrap();
    request
}
fn post(path: &str, content_type: Option<&str>, auth: Option<&str>) -> HttpRequest {
    let mut raw = format!("POST {path} HTTP/1.1\r\nHost: localhost\r\n");
    if let Some(content_type) = content_type {
        raw.push_str(&format!("Content-Type: {content_type}\r\n"));
    }
    if let Some(auth) = auth {
        raw.push_str(&format!("Authorization: {auth}\r\n"));
    }
    raw.push_str("\r\n");
    parse(&raw)
}
fn get(path: &str) -> HttpRequest {
    parse(&format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n"))
}
fn temp_web_dir(name: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "ghosts-i2p-torrent-http-{}-{name}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    path
}

#[test]
fn rpc_routes_auth_content_types_options_and_methods() {
    let mut router = TorrentHttpRouter::new(None);
    let handler = TorrentRpcHandler::new("/torrents", true);
    router
        .add_tunnel("torrents", handler, Some(("alice", "secret")), true)
        .unwrap();
    router
        .add_tunnel("", TorrentRpcHandler::new("/root", false), None, true)
        .unwrap();
    assert_eq!(router.tunnel_count(), 2);
    assert_eq!(
        router
            .add_tunnel(
                "torrents",
                TorrentRpcHandler::new("/other", true),
                None,
                true
            )
            .unwrap_err(),
        TorrentHttpError::DuplicatePath
    );
    for (user, pass) in [
        ("", "x"),
        ("x", ""),
        ("a:b", "x"),
        ("a\nb", "x"),
        ("a", "b\nc"),
    ] {
        assert_eq!(
            router
                .add_tunnel(
                    "bad",
                    TorrentRpcHandler::new("/bad", true),
                    Some((user, pass)),
                    true
                )
                .unwrap_err(),
            TorrentHttpError::InvalidAuth
        );
    }
    assert_eq!(
        basic_auth_header("alice", "secret"),
        "Basic YWxpY2U6c2VjcmV0"
    );
    let good_auth = basic_auth_header("alice", "secret");

    let options = router.handle(&parse("OPTIONS /anything HTTP/1.1\r\nHost: x\r\n\r\n"), &[]);
    assert_eq!(options.status, 204);
    assert_eq!(options.header("Server"), Some(SERVER_RPC));
    assert_eq!(options.header("Access-Control-Allow-Origin"), Some("*"));
    assert_eq!(
        options.header("Access-Control-Allow-Headers"),
        Some("Content-Type, Authorization")
    );
    assert_eq!(
        options.header("Access-Control-Allow-Methods"),
        Some("GET, POST, OPTIONS")
    );
    assert!(options.body.is_empty());

    let missing = router.handle(
        &post("/torrents/rpc", Some("application/json"), None),
        b"{}",
    );
    assert_eq!(missing.status, 401);
    assert_eq!(missing.header("Server"), Some(SERVER_RPC));
    assert_eq!(
        missing.header("WWW-Authenticate"),
        Some("Basic realm=\"i2pd torrents RPC\"")
    );
    assert_eq!(missing.header("Access-Control-Allow-Origin"), None);
    let wrong = router.handle(
        &post(
            "/torrents/rpc/",
            Some("application/json"),
            Some("Basic bad"),
        ),
        b"{}",
    );
    assert_eq!(wrong.status, 401);

    let ok = router.handle(
        &post(
            "/torrents/rpc/",
            Some("application/json; charset=utf-8"),
            Some(&good_auth),
        ),
        b"{\"method\":\"session-get\",\"arguments\":{}}",
    );
    assert_eq!(ok.status, 200);
    assert_eq!(ok.header("Server"), Some(SERVER_RPC));
    assert_eq!(
        ok.header("Content-Type"),
        Some("application/json; charset=UTF-8")
    );
    assert_eq!(ok.header("Access-Control-Allow-Origin"), Some("*"));
    assert!(
        std::str::from_utf8(&ok.body)
            .unwrap()
            .contains("\"rpc-version\":17")
    );

    let plain = router.handle(
        &post("/torrents/rpc", Some("text/plain"), Some(&good_auth)),
        b"ignored",
    );
    assert_eq!(plain.status, 204);
    assert_eq!(plain.header("Content-Type"), Some("text/plain"));
    assert!(plain.body.is_empty());
    let missing_content_type =
        router.handle(&post("/torrents/rpc", None, Some(&good_auth)), b"ignored");
    assert_eq!(missing_content_type.status, 204);
    let urlencoded = router.handle(
        &post(
            "/torrents/rpc",
            Some("application/x-www-form-urlencoded"),
            Some(&good_auth),
        ),
        b"{\"method\":\"session-stats\",\"arguments\":{}}",
    );
    assert_eq!(urlencoded.status, 200);

    let wrong_path = router.handle(
        &post("/other/rpc", Some("application/json"), Some(&good_auth)),
        b"{}",
    );
    assert_eq!(wrong_path.status, 404);
    let query_path = router.handle(
        &post(
            "/torrents/rpc?x=1",
            Some("application/json"),
            Some(&good_auth),
        ),
        b"{}",
    );
    assert_eq!(query_path.status, 404);
    let root = router.handle(
        &post("/rpc", Some("application/json"), None),
        b"{\"method\":\"dht-stats\",\"arguments\":{}}",
    );
    assert_eq!(root.status, 200);
    assert!(
        std::str::from_utf8(&root.body)
            .unwrap()
            .contains("\"supported\":false")
    );
    let put = router.handle(&parse("PUT /torrents/rpc HTTP/1.1\r\nHost: x\r\n\r\n"), &[]);
    assert_eq!(put.status, 405);
    assert_eq!(put.header("Content-Type"), Some("text/plain"));

    let bytes = ok.to_http_bytes();
    assert!(bytes.starts_with(b"HTTP/1.1 200 OK\r\n"));
    let ok_headers = std::str::from_utf8(
        &bytes[..bytes
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .unwrap()],
    )
    .unwrap();
    assert!(ok_headers.contains(&format!("Content-Length: {}", ok.body.len())));
    assert!(bytes.ends_with(&ok.body));
}

#[test]
fn web_static_files_prefixes_and_traversal_rejection() {
    let root = temp_web_dir("static");
    fs::write(root.join("index.html"), b"<h1>torrents</h1>").unwrap();
    fs::write(root.join("style.css"), b"body{}").unwrap();
    fs::write(root.join("data.unknown"), b"raw").unwrap();
    fs::create_dir(root.join("sub")).unwrap();
    fs::write(root.join("sub").join("page.txt"), b"nested").unwrap();
    let outside = root.parent().unwrap().join(format!(
        "ghosts-i2p-torrent-outside-{}.txt",
        std::process::id()
    ));
    fs::write(&outside, b"secret").unwrap();
    std::os::unix::fs::symlink(&outside, root.join("link.txt")).unwrap();
    fs::File::create(root.join("large.bin"))
        .unwrap()
        .set_len(MAX_WEB_FILE_SIZE + 1)
        .unwrap();

    let mut router = TorrentHttpRouter::new(Some(root.clone()));
    router
        .add_tunnel(
            "torrents",
            TorrentRpcHandler::new("/torrents", true),
            None,
            true,
        )
        .unwrap();
    router
        .add_tunnel(
            "disabled",
            TorrentRpcHandler::new("/disabled", true),
            None,
            false,
        )
        .unwrap();

    for path in [
        "/torrents/web",
        "/torrents/web/",
        "/torrents/web/index.html",
    ] {
        let response = router.handle(&get(path), &[]);
        assert_eq!(response.status, 200, "{path}");
        assert_eq!(response.body, b"<h1>torrents</h1>");
        assert_eq!(response.header("Server"), Some(SERVER_WEB));
        assert_eq!(
            response.header("Content-Type"),
            Some("text/html; charset=utf-8")
        );
        assert_eq!(response.header("Access-Control-Allow-Origin"), None);
    }
    let css = router.handle(&get("/torrents/web/style.css"), &[]);
    assert_eq!(css.status, 200);
    assert_eq!(css.header("Content-Type"), Some("text/css; charset=utf-8"));
    let unknown = router.handle(&get("/torrents/web/data.unknown"), &[]);
    assert_eq!(unknown.status, 200);
    assert_eq!(unknown.header("Content-Type"), None);
    assert_eq!(unknown.body, b"raw");
    let nested = router.handle(&get("/torrents/web/sub/page.txt"), &[]);
    assert_eq!(nested.status, 200);
    assert_eq!(nested.body, b"nested");
    assert_eq!(
        nested.header("Content-Type"),
        Some("text/plain; charset=utf-8")
    );

    let missing = router.handle(&get("/torrents/web/nope.html"), &[]);
    assert_eq!(missing.status, 404);
    assert_eq!(missing.header("Server"), Some(SERVER_RPC));
    let no_prefix = router.handle(&get("/web/index.html"), &[]);
    assert_eq!(no_prefix.status, 403);
    let disabled = router.handle(&get("/disabled/web/index.html"), &[]);
    assert_eq!(disabled.status, 403);
    let traversal = router.handle(&get("/torrents/web/../outside.txt"), &[]);
    assert_eq!(traversal.status, 403);
    let backslash = router.handle(&get("/torrents/web/%2e%2e/x"), &[]);
    assert_eq!(backslash.status, 404);
    let double_slash = router.handle(&get("/torrents/web//index.html"), &[]);
    assert_eq!(double_slash.status, 403);
    let symlink = router.handle(&get("/torrents/web/link.txt"), &[]);
    assert_eq!(symlink.status, 403);
    let large = router.handle(&get("/torrents/web/large.bin"), &[]);
    assert_eq!(large.status, 413);

    // Root prefix (empty rpcpath) serves `/web/...` and maps `/rpc`.
    let mut root_router = TorrentHttpRouter::new(Some(root.clone()));
    root_router
        .add_tunnel("", TorrentRpcHandler::new("/root", true), None, true)
        .unwrap();
    let root_web = root_router.handle(&get("/web/"), &[]);
    assert_eq!(root_web.status, 200);
    assert_eq!(root_web.body, b"<h1>torrents</h1>");
    let bytes = root_web.to_http_bytes();
    assert!(bytes.starts_with(b"HTTP/1.1 200 OK\r\n"));
    let header_end = bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap();
    assert!(
        std::str::from_utf8(&bytes[..header_end])
            .unwrap()
            .contains(&format!("Content-Length: {}", b"<h1>torrents</h1>".len()))
    );
    assert_eq!(&bytes[header_end + 4..], b"<h1>torrents</h1>");

    let _ = fs::remove_file(&outside);
    let _ = fs::remove_dir_all(&root);
}
