use ghosts_i2p_core::{compression::ArchiveError, time::Timestamp};
use ghosts_i2p_netdb::reseed::{
    FetchPolicy, HttpResponse, ReseedError, ReseedLimits, ReseedTransport, Su3, TrustStore,
    UnavailableTlsTransport, fetch_https_su3, fetch_yggdrasil_su3, ingest_su3, ingest_zip,
    parse_reseed_url, parse_ygg_reseed_url, pem_certificate_der,
};
use std::collections::VecDeque;
use std::time::Duration;

const PEM: &str = include_str!("fixtures/reseed_test.pem");
const VALID: &[u8] = include_bytes!("fixtures/reseed_valid.su3");
const OTHER: &[u8] = include_bytes!("fixtures/reseed_valid_other.su3");
const UNSAFE: &[u8] = include_bytes!("fixtures/reseed_unsafe.su3");
const BAD_ROUTER: &[u8] = include_bytes!("fixtures/reseed_bad_router.su3");
const NOW: Timestamp = Timestamp::from_millis(1_700_000_060_000);

fn trust() -> TrustStore {
    let mut store = TrustStore::new();
    assert_eq!(store.add_pem_certificate(PEM).unwrap(), "test-reseed");
    store
}

#[test]
fn valid_su3_verifies_and_ingests_router_infos() {
    let store = trust();
    assert_eq!(store.len(), 1);
    assert!(store.contains("test-reseed"));
    let su3 = Su3::parse(VALID, ReseedLimits::default().max_su3_content).unwrap();
    assert_eq!(su3.signer_id, "test-reseed");
    assert_eq!(su3.signature_type, 6);
    assert_eq!(su3.version, b"ghosts-i2p-test");
    su3.verify(&store).unwrap();
    let batch = ingest_su3(
        VALID,
        &store,
        &ReseedLimits::default(),
        2,
        NOW,
        Duration::ZERO,
    )
    .unwrap();
    assert_eq!(batch.signer_id, "test-reseed");
    assert_eq!(batch.routers.len(), 2);
    assert_eq!(
        batch.hashes[0].as_bytes(),
        &hex32("a4db1ba7445aa7b58ea470f23d42744fc09e1109695679256c223b8a253ef112")
    );
    assert_eq!(
        batch.hashes[1].as_bytes(),
        &hex32("5787832360de3fc04e5ba201ee954f598c7dfbee1839fb67177a267f14a6aa12")
    );
}

#[test]
fn forged_wrong_signer_headers_and_limits_fail_closed() {
    let store = trust();
    let limits = ReseedLimits::default();
    // Wrong signer CN is never looked up, even if the bytes are otherwise valid.
    assert_eq!(
        ingest_su3(OTHER, &store, &limits, 2, NOW, Duration::ZERO).unwrap_err(),
        ReseedError::UnknownSigner
    );
    // Bit flip in content or signature fails RSA-raw verification.
    let mut forged = VALID.to_vec();
    forged[100] ^= 1;
    assert_eq!(
        ingest_su3(&forged, &store, &limits, 2, NOW, Duration::ZERO).unwrap_err(),
        ReseedError::ForgedSignature
    );
    let mut forged = VALID.to_vec();
    let last = forged.len() - 1;
    forged[last] ^= 1;
    assert_eq!(
        ingest_su3(&forged, &store, &limits, 2, NOW, Duration::ZERO).unwrap_err(),
        ReseedError::ForgedSignature
    );
    // Truncation, trailing bytes, magic/header/content-type failures.
    assert_eq!(
        Su3::parse(&VALID[..VALID.len() - 1], limits.max_su3_content).unwrap_err(),
        ReseedError::Truncated
    );
    let mut trailing = VALID.to_vec();
    trailing.push(0);
    assert_eq!(
        Su3::parse(&trailing, limits.max_su3_content).unwrap_err(),
        ReseedError::TrailingBytes
    );
    let mut bad_magic = VALID.to_vec();
    bad_magic[0] = b'X';
    assert_eq!(
        Su3::parse(&bad_magic, limits.max_su3_content).unwrap_err(),
        ReseedError::BadMagic
    );
    let mut bad_type = VALID.to_vec();
    bad_type[27] = 1;
    assert_eq!(
        Su3::parse(&bad_type, limits.max_su3_content).unwrap_err(),
        ReseedError::BadContentType(1)
    );
    let mut bad_file = VALID.to_vec();
    bad_file[25] = 1;
    assert_eq!(
        Su3::parse(&bad_file, limits.max_su3_content).unwrap_err(),
        ReseedError::BadFileType(1)
    );
    let mut bad_sig_type = VALID.to_vec();
    bad_sig_type[9] = 7;
    let parsed = Su3::parse(&bad_sig_type, limits.max_su3_content).unwrap();
    assert_eq!(
        parsed.verify(&store).unwrap_err(),
        ReseedError::UnsupportedSignatureType(7)
    );
    // Content limit is enforced before allocation/decompression.
    let tiny = ReseedLimits {
        max_su3_content: 8,
        ..limits
    };
    assert_eq!(
        Su3::parse(VALID, tiny.max_su3_content).unwrap_err(),
        ReseedError::Oversized
    );
    // Network/age gates use the ordinary RouterInfo envelope checks.
    assert_eq!(
        ingest_su3(VALID, &store, &limits, 1, NOW, Duration::ZERO).unwrap_err(),
        ReseedError::RouterNetwork
    );
    let stale = Timestamp::from_millis(NOW.millis() + 40 * 3600 * 1000);
    assert_eq!(
        ingest_su3(VALID, &store, &limits, 2, stale, Duration::ZERO).unwrap_err(),
        ReseedError::RouterAge
    );
}

#[test]
fn unsafe_archives_and_bad_entries_are_rejected_after_signature_check() {
    let store = trust();
    let limits = ReseedLimits::default();
    assert_eq!(
        ingest_su3(UNSAFE, &store, &limits, 2, NOW, Duration::ZERO).unwrap_err(),
        ReseedError::Archive(ArchiveError::UnsafeName)
    );
    assert_eq!(
        ingest_su3(BAD_ROUTER, &store, &limits, 2, NOW, Duration::ZERO).unwrap_err(),
        ReseedError::InvalidRouter
    );
    let entry_limit = ReseedLimits {
        max_entries: 1,
        ..limits
    };
    assert_eq!(
        ingest_su3(VALID, &store, &entry_limit, 2, NOW, Duration::ZERO).unwrap_err(),
        ReseedError::Archive(ArchiveError::EntryLimit)
    );
    let size_limit = ReseedLimits {
        max_entry_size: 32,
        ..limits
    };
    assert!(ingest_su3(VALID, &store, &size_limit, 2, NOW, Duration::ZERO).is_err());
}

#[test]
fn local_zip_ingests_only_valid_signed_router_infos() {
    let limits = ReseedLimits::default();
    let zip = Su3::parse(VALID, limits.max_su3_content).unwrap().content;
    let batch = ingest_zip(zip, &limits, 2, NOW, Duration::ZERO).unwrap();
    assert_eq!(batch.signer_id, "local-zip");
    assert_eq!(batch.routers.len(), 2);
    assert_eq!(
        batch.hashes[0].as_bytes(),
        &hex32("a4db1ba7445aa7b58ea470f23d42744fc09e1109695679256c223b8a253ef112")
    );
    assert_eq!(
        ingest_zip(zip, &limits, 1, NOW, Duration::ZERO).unwrap_err(),
        ReseedError::RouterNetwork
    );
    let stale = Timestamp::from_millis(NOW.millis() + 40 * 3600 * 1000);
    assert_eq!(
        ingest_zip(zip, &limits, 2, stale, Duration::ZERO).unwrap_err(),
        ReseedError::RouterAge
    );
    let bad_router_zip = Su3::parse(BAD_ROUTER, limits.max_su3_content)
        .unwrap()
        .content;
    assert_eq!(
        ingest_zip(bad_router_zip, &limits, 2, NOW, Duration::ZERO).unwrap_err(),
        ReseedError::InvalidRouter
    );
    let unsafe_zip = Su3::parse(UNSAFE, limits.max_su3_content).unwrap().content;
    assert_eq!(
        ingest_zip(unsafe_zip, &limits, 2, NOW, Duration::ZERO).unwrap_err(),
        ReseedError::Archive(ArchiveError::UnsafeName)
    );
    let size_limit = ReseedLimits {
        max_entry_size: 32,
        ..limits
    };
    assert!(ingest_zip(zip, &size_limit, 2, NOW, Duration::ZERO).is_err());
}

#[test]
fn trust_store_rejects_bad_pem_and_duplicates() {
    let der = pem_certificate_der(PEM).unwrap();
    assert!(der.len() > 400);
    assert_eq!(
        pem_certificate_der("not a pem").unwrap_err(),
        ReseedError::Pem
    );
    assert!(
        pem_certificate_der("-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----").is_err()
    );
    let mut store = trust();
    assert_eq!(
        store.add_pem_certificate(PEM).unwrap_err(),
        ReseedError::Certificate
    );
    let mut empty = TrustStore::new();
    let su3 = Su3::parse(VALID, ReseedLimits::default().max_su3_content).unwrap();
    assert_eq!(su3.verify(&empty).unwrap_err(), ReseedError::UnknownSigner);
    empty.add_pem_certificate(PEM).unwrap();
    su3.verify(&empty).unwrap();
}

#[test]
fn bundled_reseed_trust_store_loads_i2pd_certificates() {
    let store = TrustStore::bundled().unwrap();
    assert_eq!(store.len(), 19);
    assert!(store.contains("acetone@mail.i2p"));
    assert!(store.contains("reseed@diva.exchange"));
    assert!(store.contains("sahil@mail.i2p"));
    assert!(!store.contains("unknown-signer"));
    let from_none = TrustStore::load_directory_or_bundled(None).unwrap();
    assert_eq!(from_none.len(), 19);
    assert!(
        TrustStore::load_directory_or_bundled(Some(std::path::Path::new(
            "/nonexistent-ghosts-i2p-certs"
        )))
        .is_err()
    );
}

#[test]
fn reseed_url_policy_rejects_ssrf_and_downgrades() {
    let parsed = parse_reseed_url("https://reseed.example.org/i2pseeds.su3").unwrap();
    assert_eq!(parsed.host, "reseed.example.org");
    assert_eq!(parsed.port, 443);
    assert_eq!(parsed.path, "/i2pseeds.su3");
    let parsed = parse_reseed_url("https://reseed.example.org:8443/a?b=c").unwrap();
    assert_eq!(parsed.port, 8443);
    assert_eq!(parsed.path, "/a?b=c");
    for bad in [
        "http://reseed.example.org/i2pseeds.su3",
        "https://user:pass@reseed.example.org/i2pseeds.su3",
        "https://127.0.0.1/i2pseeds.su3",
        "https://[::1]/i2pseeds.su3",
        "https://localhost/i2pseeds.su3",
        "https://reseed.localhost/i2pseeds.su3",
        "https://printer.local/i2pseeds.su3",
        "https://singlelabel/i2pseeds.su3",
        "https://reseed.example.org/a#frag",
        "https://reseed.example.org/bad path",
        "ftp://reseed.example.org/a",
    ] {
        assert!(parse_reseed_url(bad).is_err(), "accepted {bad}");
    }
}

struct FakeTransport {
    responses: VecDeque<Result<HttpResponse, ReseedError>>,
    calls: Vec<(String, u16, String)>,
}
impl FakeTransport {
    fn new(responses: Vec<Result<HttpResponse, ReseedError>>) -> Self {
        Self {
            responses: responses.into(),
            calls: Vec::new(),
        }
    }
}
impl ReseedTransport for FakeTransport {
    fn get(&mut self, host: &str, port: u16, path: &str) -> Result<HttpResponse, ReseedError> {
        self.calls.push((host.to_owned(), port, path.to_owned()));
        self.responses
            .pop_front()
            .unwrap_or(Err(ReseedError::HttpStatus(599)))
    }
}
fn response(status: u16, headers: &[(&str, &str)], body: &[u8]) -> HttpResponse {
    HttpResponse {
        status,
        headers: headers
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
        body: body.to_vec(),
    }
}

#[test]
fn fetch_policy_redirects_retries_and_tls_gate_offline() {
    // Direct success through fake transport; returned bytes parse/verify.
    let mut fake = FakeTransport::new(vec![Ok(response(200, &[], VALID))]);
    let fetched = fetch_https_su3(
        "https://reseed.example.org/i2pseeds.su3",
        &FetchPolicy::default(),
        &mut fake,
    )
    .unwrap();
    assert_eq!(fetched, VALID);
    assert_eq!(fake.calls.len(), 1);
    Su3::parse(&fetched, ReseedLimits::default().max_su3_content)
        .unwrap()
        .verify(&trust())
        .unwrap();

    // Same-host relative redirect followed.
    let mut fake = FakeTransport::new(vec![
        Ok(response(302, &[("Location", "/other.su3")], b"")),
        Ok(response(200, &[], VALID)),
    ]);
    let fetched = fetch_https_su3(
        "https://reseed.example.org/i2pseeds.su3",
        &FetchPolicy::default(),
        &mut fake,
    )
    .unwrap();
    assert_eq!(fetched, VALID);
    assert_eq!(fake.calls.len(), 2);
    assert_eq!(fake.calls[0].2, "/i2pseeds.su3");
    assert_eq!(fake.calls[1].2, "/other.su3");

    // Cross-host redirect rejected by default, allowed only when configured.
    let resp = || {
        vec![
            Ok(response(
                301,
                &[("location", "https://evil.example.net/x.su3")],
                b"",
            )),
            Ok(response(200, &[], VALID)),
        ]
    };
    let mut fake = FakeTransport::new(resp());
    assert_eq!(
        fetch_https_su3(
            "https://reseed.example.org/i2pseeds.su3",
            &FetchPolicy::default(),
            &mut fake,
        )
        .unwrap_err(),
        ReseedError::RedirectPolicy
    );
    let mut fake = FakeTransport::new(resp());
    let policy = FetchPolicy {
        allow_cross_host_redirects: true,
        ..FetchPolicy::default()
    };
    assert_eq!(
        fetch_https_su3(
            "https://reseed.example.org/i2pseeds.su3",
            &policy,
            &mut fake
        )
        .unwrap(),
        VALID
    );
    // http redirect downgrade rejected even when cross-host allowed.
    let mut fake = FakeTransport::new(vec![Ok(response(
        302,
        &[("Location", "http://reseed.example.org/x")],
        b"",
    ))]);
    assert!(
        fetch_https_su3(
            "https://reseed.example.org/i2pseeds.su3",
            &policy,
            &mut fake,
        )
        .is_err()
    );

    // Redirect loop bound.
    let mut redirects = Vec::new();
    for _ in 0..5 {
        redirects.push(Ok(response(302, &[("Location", "/loop")], b"")));
    }
    let mut fake = FakeTransport::new(redirects);
    assert_eq!(
        fetch_https_su3(
            "https://reseed.example.org/i2pseeds.su3",
            &FetchPolicy::default(),
            &mut fake,
        )
        .unwrap_err(),
        ReseedError::RedirectLimit
    );

    // 5xx/transport errors retry up to max_attempts; 404 does not retry.
    let mut fake = FakeTransport::new(vec![
        Err(ReseedError::HttpStatus(503)),
        Ok(response(200, &[], VALID)),
    ]);
    assert_eq!(
        fetch_https_su3(
            "https://reseed.example.org/i2pseeds.su3",
            &FetchPolicy::default(),
            &mut fake,
        )
        .unwrap(),
        VALID
    );
    assert_eq!(fake.calls.len(), 2);
    let mut fake = FakeTransport::new(vec![
        Ok(response(503, &[], b"")),
        Ok(response(503, &[], b"")),
        Ok(response(503, &[], b"")),
        Ok(response(200, &[], VALID)),
    ]);
    assert_eq!(
        fetch_https_su3(
            "https://reseed.example.org/i2pseeds.su3",
            &FetchPolicy::default(),
            &mut fake,
        )
        .unwrap_err(),
        ReseedError::HttpStatus(503)
    );
    assert_eq!(fake.calls.len(), 3);
    let mut fake = FakeTransport::new(vec![Ok(response(404, &[], b""))]);
    assert_eq!(
        fetch_https_su3(
            "https://reseed.example.org/i2pseeds.su3",
            &FetchPolicy::default(),
            &mut fake,
        )
        .unwrap_err(),
        ReseedError::HttpStatus(404)
    );
    assert_eq!(fake.calls.len(), 1);
    // Body cap.
    let mut fake = FakeTransport::new(vec![Ok(response(200, &[], &[0u8; 100]))]);
    let small = FetchPolicy {
        max_body: 10,
        ..FetchPolicy::default()
    };
    assert_eq!(
        fetch_https_su3("https://reseed.example.org/x", &small, &mut fake).unwrap_err(),
        ReseedError::Oversized
    );
    // Default transport remains disabled until an approved pure-Rust TLS chain.
    let mut disabled = UnavailableTlsTransport;
    assert_eq!(
        fetch_https_su3(
            "https://reseed.example.org/i2pseeds.su3",
            &FetchPolicy::default(),
            &mut disabled,
        )
        .unwrap_err(),
        ReseedError::TlsProviderUnavailable
    );
}

fn hex32(text: &str) -> [u8; 32] {
    let bytes: Vec<u8> = (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    bytes.try_into().unwrap()
}

#[test]
fn yggdrasil_reseed_urls_validate_only_mesh_ipv6_and_use_fetch_policy() {
    let parsed = parse_ygg_reseed_url("http://[324:71e:281a:9ed3::ace]:7070/").unwrap();
    assert_eq!(
        parsed.host.parse::<std::net::Ipv6Addr>().unwrap(),
        "324:71e:281a:9ed3::ace"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
    );
    assert_eq!(parsed.port, 7070);
    assert_eq!(parsed.path, "/i2pseeds.su3");
    let default_port = parse_ygg_reseed_url("http://[301:65b9:c7cd:9a36::1]").unwrap();
    assert_eq!(default_port.port, 80);
    for bad in [
        "https://[324::1]/",
        "http://[2001:db8::1]/",
        "http://[::1]/",
        "http://127.0.0.1/",
        "http://reseed.example.org/",
        "http://[324::1]:0/",
        "http://user@[324::1]/",
        "http://[324::1]/x?y=1",
    ] {
        assert!(parse_ygg_reseed_url(bad).is_err(), "accepted {bad}");
    }
    let mut fake = FakeTransport::new(vec![
        Ok(response(302, &[("Location", "/other.su3")], b"")),
        Ok(response(200, &[], VALID)),
    ]);
    let fetched = fetch_yggdrasil_su3(
        "http://[324:71e:281a:9ed3::ace]:7070/",
        &FetchPolicy::default(),
        &mut fake,
    )
    .unwrap();
    assert_eq!(fetched, VALID);
    assert_eq!(fake.calls.len(), 2);
    assert_eq!(fake.calls[0].1, 7070);
    assert_eq!(fake.calls[0].2, "/i2pseeds.su3");
    assert_eq!(fake.calls[1].2, "/other.su3");
    let mut fake = FakeTransport::new(vec![
        Ok(response(
            302,
            &[("Location", "http://[301:65b9:c7cd:9a36::1]/x.su3")],
            b"",
        )),
        Ok(response(200, &[], VALID)),
    ]);
    assert_eq!(
        fetch_yggdrasil_su3("http://[324::1]/", &FetchPolicy::default(), &mut fake).unwrap_err(),
        ReseedError::RedirectPolicy
    );
}
