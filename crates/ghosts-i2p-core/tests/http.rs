//! HTTP parsing tests. The URL/request/response/chunked vectors in the first
//! sections are ported from i2pd `tests/test-http-*.cpp` (BSD-3-Clause, pinned
//! revision) and adapted to this crate's fallible API. Additional cases cover
//! length-ambiguity rejection and bounds that the reference does not enforce.

use ghosts_i2p_core::http::*;

fn limits() -> HttpLimits {
    HttpLimits::default()
}

#[test]
fn url_parse_matches_reference_vectors() {
    let mut url = Url::default();
    assert!(url.parse("https://127.0.0.1:7070/asdasd?12345"));
    assert_eq!(url.schema, "https");
    assert_eq!(url.host, "127.0.0.1");
    assert_eq!(url.port, 7070);
    assert_eq!(url.path, "/asdasd");
    assert!(url.has_query);
    assert_eq!(url.query, "12345");
    assert_eq!(url.to_string(), "https://127.0.0.1:7070/asdasd?12345");

    assert!(url.parse("http://user:password@site.com:8080/asdasd?123456"));
    assert_eq!((url.user.as_str(), url.pass.as_str()), ("user", "password"));
    assert_eq!(url.host, "site.com");
    assert_eq!(url.port, 8080);

    assert!(url.parse("http://user:@site.com/asdasd?name=value1&name=value2"));
    assert_eq!(url.user, "user");
    assert_eq!(url.pass, "");
    assert_eq!(url.port, 0);

    // A ':' inside the authority but with no port digits after '@'.
    assert!(url.parse("http://@site.com:800/asdasd?"));
    assert!(url.has_query);
    assert_eq!(url.query, "");

    assert!(url.parse("http://@site.com:17"));
    assert_eq!(url.path, "");
    assert!(!url.has_query);

    // Invalid port fails, but the already-parsed authority stays populated.
    assert!(!url.parse("http://user:password@site.com:err_port/asdasd"));
    assert_eq!(url.host, "site.com");
    assert_eq!(url.path, "");
    assert!(!url.has_query);

    assert!(url.parse("http://user:password@site.com:84/asdasd/@17#frag"));
    assert_eq!(url.path, "/asdasd/@17");
    assert_eq!(url.frag, "frag");

    assert!(!url.parse("http://"));
    assert!(!url.parse("http://user@"));
    assert!(!url.parse(""));
}

#[test]
fn url_query_parsing_is_first_wins() {
    let mut url = Url::default();
    assert!(url.parse("http://user@site.com/asdasd?name1=value1&name2&name3=value2"));
    let params = url.parse_query();
    assert_eq!(params.len(), 3);
    assert_eq!(params.get("name1").map(String::as_str), Some("value1"));
    assert_eq!(params.get("name2").map(String::as_str), Some(""));
    assert_eq!(params.get("name3").map(String::as_str), Some("value2"));
    let mut url2 = Url::default();
    assert!(url2.parse("http://h/p?a=1&a=2"));
    assert_eq!(url2.parse_query().get("a").map(String::as_str), Some("1"));
}

#[test]
fn url_ipv6_and_i2p_helpers() {
    let mut url = Url::default();
    assert!(url.parse("http://[::1]:8080/path"));
    assert!(url.ipv6);
    assert_eq!(url.host, "::1");
    assert_eq!(url.port, 8080);
    assert!(url.parse("http://site.i2p/"));
    assert!(url.is_i2p());
}

#[test]
fn request_parse_matches_reference_vectors() {
    let buf =
        b"GET / HTTP/1.0\r\nUser-Agent: curl/7.26.0\r\nHost: inr.i2p\r\nAccept: */*\r\n\r\ntest";
    let (request, end) = Request::parse(buf, &limits()).unwrap().unwrap();
    assert_eq!(end, buf.len() - 4);
    assert_eq!(request.version, "HTTP/1.0");
    assert_eq!(request.method, "GET");
    assert_eq!(request.uri, "/");
    assert_eq!(request.headers.len(), 3);
    assert_eq!(request.headers.count("Host"), 1);
    assert_eq!(request.header("host"), Some("inr.i2p"));
    assert_eq!(request.header("Accept"), Some("*/*"));
    assert_eq!(request.header("User-Agent"), Some("curl/7.26.0"));

    let (request, end) = Request::parse(b"GET / HTTP/1.0\r\n\r\n", &limits())
        .unwrap()
        .unwrap();
    assert_eq!(end, 18);
    assert!(request.headers.is_empty());
}

#[test]
fn request_parse_rejects_bad_input_and_reports_incomplete() {
    assert!(matches!(
        Request::parse(b"GET / HTTP/1.0\r\n", &limits()),
        Ok(None)
    ));
    assert_eq!(
        Request::parse(b"FOO / HTTP/1.0\r\n\r\n", &limits()),
        Err(HttpError::Malformed)
    );
    assert_eq!(
        Request::parse(b"GET / HTTP/9.9\r\n\r\n", &limits()),
        Err(HttpError::Malformed)
    );
    // A header value must be preceded by whitespace after the colon.
    assert_eq!(
        Request::parse(b"GET / HTTP/1.0\r\nHost:inr.i2p\r\n\r\n", &limits()),
        Err(HttpError::Malformed)
    );
    let small = HttpLimits {
        max_headers: 1,
        ..limits()
    };
    let two_headers = b"GET / HTTP/1.0\r\nA: 1\r\nB: 2\r\n\r\n";
    assert_eq!(
        Request::parse(two_headers, &small),
        Err(HttpError::TooManyHeaders)
    );
    let tight = HttpLimits {
        max_header_bytes: 8,
        ..limits()
    };
    assert_eq!(
        Request::parse(b"GET / HTTP/1.0\r\n\r\n", &tight),
        Err(HttpError::TooLarge)
    );
}

#[test]
fn response_parse_matches_reference_vectors() {
    let buf = b"HTTP/1.1 304 Not Modified\r\nDate: Thu, 14 Apr 2016 00:00:00 GMT\r\nServer: nginx/1.2.1\r\nContent-Length: 536\r\n\r\n";
    let (response, end) = Response::parse(buf, &limits()).unwrap().unwrap();
    assert_eq!(end, buf.len());
    assert_eq!(response.version, "HTTP/1.1");
    assert_eq!(response.status, "Not Modified");
    assert_eq!(response.code, 304);
    assert_eq!(response.headers.len(), 3);
    assert_eq!(
        response.header("Date"),
        Some("Thu, 14 Apr 2016 00:00:00 GMT")
    );
    assert!(!response.is_chunked());
    assert_eq!(response.content_length().unwrap(), Some(536));

    let buf = b"HTTP/1.1 200 OK\r\ncontent-type: text/html\r\nCONTENT-LENGTH: 42\r\ntransfer-encoding: chunked\r\ncontent-encoding: gzip\r\n\r\n";
    let (response, _) = Response::parse(buf, &limits()).unwrap().unwrap();
    assert_eq!(response.code, 200);
    assert_eq!(response.content_length().unwrap(), Some(42));
    assert!(response.is_chunked());
    assert!(response.is_gzipped(true));
    assert!(!response.is_gzipped(false) || response.is_gzipped(true));

    let buf = b"HTTP/1.1 302 Found\r\nlocation: https://example.com/new\r\n\r\n";
    let (response, _) = Response::parse(buf, &limits()).unwrap().unwrap();
    assert_eq!(response.header("LOCATION"), Some("https://example.com/new"));
    assert_eq!(status_text(response.code), "Found");
}

#[test]
fn response_rejects_ambiguous_and_malformed_framing() {
    let dup = b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n";
    let (response, _) = Response::parse(dup, &limits()).unwrap().unwrap();
    assert_eq!(response.content_length(), Err(HttpError::AmbiguousLength));
    assert_eq!(response.framing(), Err(HttpError::AmbiguousLength));

    let conflict = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n";
    let (response, _) = Response::parse(conflict, &limits()).unwrap().unwrap();
    assert_eq!(response.framing(), Err(HttpError::AmbiguousLength));

    let unsupported = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n";
    let (response, _) = Response::parse(unsupported, &limits()).unwrap().unwrap();
    assert_eq!(
        response.framing(),
        Err(HttpError::UnsupportedTransferEncoding)
    );

    let length = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n";
    let (response, _) = Response::parse(length, &limits()).unwrap().unwrap();
    assert_eq!(response.framing().unwrap(), BodyFraming::Length(10));

    let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    let (response, _) = Response::parse(chunked, &limits()).unwrap().unwrap();
    assert_eq!(response.framing().unwrap(), BodyFraming::Chunked);

    let none = b"HTTP/1.1 200 OK\r\n\r\n";
    let (response, _) = Response::parse(none, &limits()).unwrap().unwrap();
    assert_eq!(response.framing().unwrap(), BodyFraming::None);

    let bad_code = b"HTTP/1.1 999 Nope\r\n\r\n";
    assert_eq!(
        Response::parse(bad_code, &limits()),
        Err(HttpError::Malformed)
    );
}

#[test]
fn url_decode_matches_reference_vectors() {
    assert_eq!(
        url_decode("/%D1%81%D1%82%D1%80%D0%B0%D0%BD%D0%B8%D1%86%D0%B0/", false),
        "/страница/"
    );
    assert_eq!(url_decode("/%00/", false), "/%00/");
    assert_eq!(url_decode("/%00/", true).as_bytes(), b"/\0/");
    assert_eq!(url_decode("a%2", false), "a%2");
    assert_eq!(url_decode("plain", false), "plain");
}

#[test]
fn merge_chunked_matches_reference_vectors() {
    let body = b"4\r\nHTTP\r\nA\r\n response \r\nE\r\nwith \r\nchunks.\r\n0\r\n\r\n";
    assert_eq!(
        merge_chunked(body, &limits()).unwrap(),
        b"HTTP response with \r\nchunks."
    );
    assert_eq!(merge_chunked(b"0\r\n\r\n", &limits()).unwrap(), b"");
    // A chunk that promises more bytes than it carries is incomplete.
    assert_eq!(
        merge_chunked(b"20\r\nshort\r\n", &limits()),
        Err(HttpError::Incomplete)
    );
    // A chunk larger than the configured cap is rejected.
    let tiny = HttpLimits {
        max_chunk: 4,
        ..limits()
    };
    assert_eq!(
        merge_chunked(b"5\r\nhello\r\n0\r\n\r\n", &tiny),
        Err(HttpError::TooLarge)
    );
    // Missing CRLF terminator after a chunk.
    assert_eq!(
        merge_chunked(b"3\r\nabcXX0\r\n\r\n", &limits()),
        Err(HttpError::InvalidChunk)
    );
    assert_eq!(
        merge_chunked(b"zz\r\n", &limits()),
        Err(HttpError::InvalidChunk)
    );
}

#[test]
fn status_text_covers_known_codes() {
    assert_eq!(status_text(200), "OK");
    assert_eq!(status_text(404), "Not Found");
    assert_eq!(status_text(504), "Gateway Timeout");
    assert_eq!(status_text(299), "Unknown Status");
}

// i2pd 38bf40e0 tests/test-http-url.cpp: no implicit path in full URLs.
#[test]
fn absolute_url_preserves_empty_path_but_request_target_has_slash() {
    for input in [
        "http://[2001:db8::1]",
        "http://site.i2p:8080",
        "https://site.i2p?x=1",
    ] {
        let mut url = Url::default();
        assert!(url.parse(input));
        assert_eq!(url.path, "");
        assert_eq!(url.to_string(), input);
        assert_eq!(
            url.to_request_target(),
            if url.has_query { "/?x=1" } else { "/" }
        );
    }
}

#[test]
fn html_escape_matches_reference_and_bounds_expansion() {
    let text = "é&<>\"'&amp;";
    let expected = "é&amp;&lt;&gt;&quot;&#39;&amp;amp;";
    assert_eq!(html_escape(text, expected.len()).unwrap(), expected);
    assert_eq!(
        html_escape(text, expected.len() - 1),
        Err(HttpError::TooLarge)
    );
    assert_eq!(html_escape("é", 1), Err(HttpError::TooLarge));
    assert_eq!(html_escape("", 0).unwrap(), "");
}
