use ghosts_i2p_client::bob::{BobBackend, BobSession, MemoryBobBackend, TunnelType, VERSION};

fn send(
    session: &mut BobSession,
    backend: &mut MemoryBobBackend,
    line: &str,
) -> (Vec<String>, bool) {
    let reply = session.handle_line(backend, line);
    (reply.lines, reply.close)
}

#[test]
fn bob_banner_commands_keys_status_and_lookup() {
    let mut backend = MemoryBobBackend::new();
    let (public, _private) = backend.generate_keys().unwrap();
    backend
        .known_addresses_mut()
        .insert("peer.i2p".to_owned(), public.clone());
    assert_eq!(
        BobSession::banner(),
        vec![VERSION.to_owned(), "OK".to_owned()]
    );
    let mut session = BobSession::new();
    assert_eq!(
        send(&mut session, &mut backend, "wat").0,
        ["ERROR unknown command"]
    );
    assert_eq!(
        send(&mut session, &mut backend, "setnick").0,
        ["ERROR no nickname has been set"]
    );
    assert_eq!(
        send(&mut session, &mut backend, "setnick alpha").0,
        ["OK Nickname set to alpha"]
    );
    assert_eq!(session.nickname(), "alpha");
    let (lines, close) = send(&mut session, &mut backend, "newkeys");
    assert!(!close);
    let new_public = lines[0].strip_prefix("OK ").unwrap().to_owned();
    assert!(new_public.len() > 500);
    let (lines, _) = send(&mut session, &mut backend, "getdest");
    assert_eq!(lines[0], format!("OK {new_public}"));
    let (lines, _) = send(&mut session, &mut backend, "getkeys");
    let private = lines[0].strip_prefix("OK ").unwrap().to_owned();
    assert!(private.len() > 500);
    assert_eq!(
        send(&mut session, &mut backend, "setkeys bad").0,
        ["ERROR invalid keys"]
    );
    assert_eq!(
        send(&mut session, &mut backend, &format!("setkeys {private}")).0,
        [format!("OK {new_public}")]
    );
    assert_eq!(
        send(&mut session, &mut backend, "setnick alpha").0,
        ["OK Nickname set to alpha"]
    );
    assert_eq!(
        send(&mut session, &mut backend, "outport").0,
        ["ERROR empty outport"]
    );
    assert_eq!(
        send(&mut session, &mut backend, "outport 70000").0,
        ["ERROR port out of range"]
    );
    assert_eq!(
        send(&mut session, &mut backend, "inport 0").0,
        ["OK inbound port set"]
    );
    assert_eq!(
        send(&mut session, &mut backend, "outhost 127.0.0.1").0,
        ["OK outhost set"]
    );
    assert_eq!(
        send(&mut session, &mut backend, "outport 9000").0,
        ["OK outbound port set"]
    );
    assert_eq!(
        send(&mut session, &mut backend, "start").0,
        ["OK Tunnel starting"]
    );
    assert_eq!(
        send(&mut session, &mut backend, "start").0,
        ["ERROR tunnel is active"]
    );
    assert_eq!(
        send(&mut session, &mut backend, "quiet true").0,
        ["ERROR tunnel is active"]
    );
    let (lines, _) = send(&mut session, &mut backend, "status alpha");
    assert!(
        lines[0].starts_with("OK DATA NICKNAME: alpha STARTING: false RUNNING: true"),
        "{lines:?}"
    );
    assert!(lines[0].contains(
        "KEYS: true QUIET: false INPORT: not_set INHOST: not_set OUTPORT: 9000 OUTHOST: 127.0.0.1"
    ));
    let (lines, _) = send(&mut session, &mut backend, "list");
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[0].starts_with("DATA NICKNAME: alpha"));
    assert_eq!(lines[1], "OK Listing done");
    assert_eq!(
        send(&mut session, &mut backend, "stop").0,
        ["OK Tunnel stopping"]
    );
    assert_eq!(
        send(&mut session, &mut backend, "stop").0,
        ["ERROR tunnel is inactive"]
    );
    assert_eq!(
        send(&mut session, &mut backend, "setnick alpha").0,
        ["ERROR tunnel is active"]
    );
    let mut other = BobSession::new();
    assert_eq!(
        send(&mut other, &mut backend, "getnick alpha").0,
        ["OK Nickname set to alpha"]
    );
    assert_eq!(
        send(&mut other, &mut backend, "getnick missing").0,
        ["ERROR no nickname has been set"]
    );
    assert_eq!(
        send(&mut session, &mut backend, "lookup peer.i2p").0,
        [format!("OK {}", public_b64(&public))]
    );
    assert_eq!(
        send(&mut session, &mut backend, "lookuplocal peer.i2p").0,
        [format!("OK {}", public_b64(&public))]
    );
    assert_eq!(
        send(&mut session, &mut backend, "lookup missing.i2p").0,
        ["ERROR Address Not found"]
    );
    assert!(
        send(&mut session, &mut backend, "ping peer.i2p").0[0].starts_with("OK pong: time=0 ms")
    );
    assert_eq!(
        send(&mut session, &mut backend, "ping missing.i2p").0,
        ["ERROR Address Not found"]
    );
    assert_eq!(send(&mut session, &mut backend, "clear").0, ["OK cleared"]);
    assert_eq!(
        send(&mut session, &mut backend, "status alpha").0,
        ["ERROR no nickname has been set"]
    );
    let (lines, _) = send(&mut session, &mut backend, "list");
    assert_eq!(lines, ["OK Listing done"]);
    let (lines, _) = send(&mut session, &mut backend, "help");
    assert!(
        lines[0].starts_with("OK COMMANDS: clear getdest"),
        "{lines:?}"
    );
    assert_eq!(
        send(&mut session, &mut backend, "help start").0,
        ["OK start - Starts the current nicknamed tunnel."]
    );
    assert_eq!(
        send(&mut session, &mut backend, "help nope").0,
        ["ERROR No such command"]
    );
    let (lines, close) = send(&mut session, &mut backend, "quit");
    assert_eq!(lines, ["OK Bye!"]);
    assert!(close);
    let (lines, close) = send(&mut session, &mut backend, "zap");
    assert!(lines.is_empty());
    assert!(close);
}

fn public_b64(identity: &[u8]) -> String {
    use ghosts_i2p_core::encoding::{Limits, base64_encode};
    let mut out = vec![0u8; 2048];
    let capacity = out.len();
    let n = base64_encode(
        identity,
        &mut out,
        Limits {
            input: identity.len(),
            output: capacity,
        },
    )
    .unwrap();
    out.truncate(n);
    String::from_utf8(out).unwrap()
}

#[test]
fn bob_start_validation_options_and_proxy_types() {
    let mut backend = MemoryBobBackend::new();
    let mut session = BobSession::new();
    send(&mut session, &mut backend, "setnick proxy");
    assert_eq!(
        send(&mut session, &mut backend, "start").0,
        ["ERROR Keys must be set."]
    );
    send(&mut session, &mut backend, "newkeys");
    assert_eq!(
        send(&mut session, &mut backend, "start").0,
        ["ERROR (inhost):inport or outhost:outport must be set."]
    );
    send(&mut session, &mut backend, "inhost not-an-ip");
    send(&mut session, &mut backend, "inport 1080");
    assert_eq!(
        send(&mut session, &mut backend, "start").0,
        ["ERROR inhost must be a valid IPv4 address."]
    );
    send(&mut session, &mut backend, "inhost 127.0.0.1");
    send(&mut session, &mut backend, "outhost not-an-ip");
    send(&mut session, &mut backend, "outport 8080");
    assert_eq!(
        send(&mut session, &mut backend, "start").0,
        ["ERROR outhost must be a IPv4 address."]
    );
    send(&mut session, &mut backend, "outhost 127.0.0.1");
    assert_eq!(
        send(&mut session, &mut backend, "quiet maybe").0,
        ["ERROR invalid quiet value"]
    );
    assert_eq!(
        send(&mut session, &mut backend, "quiet true").0,
        ["OK Quiet set"]
    );
    assert_eq!(
        send(&mut session, &mut backend, "option bad").0,
        ["ERROR malformed"]
    );
    assert_eq!(
        send(&mut session, &mut backend, "option i2cp.leaseSetType=5").0,
        ["OK option i2cp.leaseSetType set to 5"]
    );
    assert_eq!(
        send(&mut session, &mut backend, "settunneltype nope").0,
        ["ERROR no tunnel type has been set"]
    );
    assert_eq!(
        send(&mut session, &mut backend, "settunneltype socks").0,
        ["OK tunnel type set to SOCKS"]
    );
    assert_eq!(
        send(&mut session, &mut backend, "start").0,
        ["OK Tunnel starting"]
    );
    let status = backend.destination_status("proxy").unwrap();
    assert!(status.proxy_started);
    assert_eq!(status.proxy_type, "SOCKS");
    assert!(!status.running);
    send(&mut session, &mut backend, "stop");
    assert_eq!(
        send(&mut session, &mut backend, "settunneltype httpproxy").0,
        ["OK tunnel type set to HTTP proxy"]
    );
    assert_eq!(
        send(&mut session, &mut backend, "start").0,
        ["OK Tunnel starting"]
    );
    assert_eq!(
        backend.destination_status("proxy").unwrap().proxy_type,
        "HTTPPROXY"
    );
    send(&mut session, &mut backend, "stop");
    assert_eq!(backend.statuses().len(), 1);
    assert_eq!(TunnelType::Standard.proxy_name(), "");
    // Invalid explicit legacy key types fail closed.
    assert_eq!(
        send(&mut session, &mut backend, "newkeys 0").0,
        ["ERROR unsupported signature type"]
    );
    assert_eq!(
        send(&mut session, &mut backend, "newkeys 7 6").0,
        ["ERROR unsupported crypto type"]
    );
}
