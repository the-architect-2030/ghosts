use ghosts_i2p_client::{
    address_book::AddressBook,
    sam::{Error, MAX_LINE, SamServer, SendKind, Style, parse_send},
};
use ghosts_i2p_core::encoding::{Limits, base64_encode};
use ghosts_i2p_protocol::identity::{KeyRole, PrivateKeys};

fn destination() -> String {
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
    String::from_utf8(out).unwrap()
}

#[test]
fn sam_v3_hello_sessions_naming_dest_and_limits() {
    let mut book = AddressBook::new();
    let dest = destination();
    book.insert_local("example.i2p", &dest).unwrap();
    let mut sam = SamServer::new(book);
    let replies = sam
        .feed(b"HELLO VERSION MIN=3.0 MAX=3.3\nHELLO VERSION MIN=3.0 MAX=9.0\n")
        .unwrap();
    assert_eq!(replies[0], "HELLO REPLY RESULT=OK VERSION=3.3");
    assert_eq!(replies[1], "HELLO REPLY RESULT=OK VERSION=3.3");
    assert_eq!(
        sam.handle_line("HELLO VERSION MIN=4.0 MAX=4.1"),
        "HELLO REPLY RESULT=NOVERSION"
    );
    let create = format!("SESSION CREATE STYLE=STREAM ID=s1 DESTINATION={dest}");
    let out = sam.handle_line(&create);
    assert!(out.starts_with("SESSION STATUS RESULT=OK DESTINATION="));
    assert_eq!(sam.sessions(), 1);
    assert!(sam.handle_line(&create).contains("DUPLICATED_ID"));
    assert!(
        sam.handle_line("SESSION CREATE STYLE=RAW ID=s2 DESTINATION=bad")
            .contains("INVALID_DESTINATION")
    );
    let master = format!(
        "SESSION CREATE STYLE=MASTER ID=master DESTINATION={}",
        destination()
    );
    assert!(
        sam.handle_line(&master)
            .starts_with("SESSION STATUS RESULT=OK")
    );
    assert_eq!(sam.session_style("master"), Some(Style::Master));
    assert!(
        sam.handle_line("SESSION ADD STYLE=STREAM ID=sub")
            .starts_with("SESSION STATUS RESULT=OK")
    );
    assert_eq!(sam.session_style("sub"), Some(Style::Stream));
    assert!(
        sam.handle_line("SESSION REMOVE ID=sub")
            .contains("RESULT=OK")
    );
    assert!(
        sam.handle_line("SESSION REMOVE ID=master")
            .contains("RESULT=OK")
    );
    let raw = format!(
        "SESSION CREATE STYLE=RAW ID=raw1 DESTINATION={}",
        destination()
    );
    assert!(
        sam.handle_line(&raw)
            .starts_with("SESSION STATUS RESULT=OK")
    );
    assert_eq!(sam.session_style("raw1"), Some(Style::Raw));
    let datagram = format!(
        "SESSION CREATE STYLE=DATAGRAM2 ID=dg1 DESTINATION={}",
        destination()
    );
    assert!(
        sam.handle_line(&datagram)
            .starts_with("SESSION STATUS RESULT=OK")
    );
    assert_eq!(sam.session_style("dg1"), Some(Style::Datagram(2)));
    assert!(sam.handle_line("PING hello").starts_with("PONG hello"));
    let (kind, request) = parse_send("DATAGRAM SEND ID=dg1 DESTINATION=x SIZE=3").unwrap();
    assert_eq!(kind, SendKind::Datagram);
    assert_eq!(request.session, "dg1");
    assert_eq!(request.size, 3);
    assert!(parse_send("DATAGRAM SEND ID=dg1 DESTINATION=x SIZE=99999").is_none());
    assert!(
        sam.handle_line("SESSION REMOVE ID=raw1")
            .contains("RESULT=OK")
    );
    assert!(
        sam.handle_line("SESSION REMOVE ID=dg1")
            .contains("RESULT=OK")
    );
    assert!(
        sam.handle_line("SESSION REMOVE ID=s1")
            .contains("RESULT=OK")
    );
    assert_eq!(sam.sessions(), 0);
    let out = sam.handle_line("NAMING LOOKUP NAME=example.i2p");
    assert!(out.starts_with("NAMING REPLY RESULT=OK NAME=example.i2p VALUE="));
    assert!(
        sam.handle_line("NAMING LOOKUP NAME=missing.i2p")
            .contains("KEY_NOT_FOUND")
    );
    assert!(
        sam.handle_line("DEST GENERATE")
            .starts_with("DEST REPLY RESULT=OK")
    );
    assert!(
        sam.handle_line("STREAM CONNECT ID=unknown DESTINATION=bad")
            .contains("INVALID_ID")
    );
    assert!(sam.handle_line("wat").contains("UNKNOWN"));
    let mut split = SamServer::new(AddressBook::new());
    assert!(split.feed(b"HELLO VER").unwrap().is_empty());
    assert_eq!(
        split.feed(b"SION MIN=3.0 MAX=3.0\n").unwrap()[0],
        "HELLO REPLY RESULT=OK VERSION=3.0"
    );
    let long = "A".repeat(MAX_LINE + 2);
    assert_eq!(split.feed(long.as_bytes()).err(), Some(Error::LineTooLong));
}

#[test]
fn sam_option_matrix_transient_master_silent_and_destination_generation() {
    let mut book = AddressBook::new();
    let dest = destination();
    book.insert_local("example.i2p", &dest).unwrap();
    let mut sam = SamServer::new(book);
    // MASTER and SESSION ADD require negotiated SAM 3.3.
    assert_eq!(
        sam.handle_line("HELLO VERSION MIN=3.0 MAX=3.0"),
        "HELLO REPLY RESULT=OK VERSION=3.0"
    );
    assert!(
        sam.handle_line(&format!(
            "SESSION CREATE STYLE=MASTER ID=old DESTINATION={dest}"
        ))
        .contains("I2P_ERROR")
    );
    assert!(
        sam.handle_line("SESSION ADD STYLE=STREAM ID=subold")
            .contains("I2P_ERROR")
    );
    assert_eq!(
        sam.handle_line("HELLO VERSION MIN=3.3 MAX=3.3"),
        "HELLO REPLY RESULT=OK VERSION=3.3"
    );
    assert_eq!(sam.version(), (3, 3));

    // SESSION ADD without a master fails explicitly.
    assert!(
        sam.handle_line("SESSION ADD STYLE=STREAM ID=orphan")
            .contains("Wrong session type")
    );

    // Transient destination creation and duplicate-destination refusal.
    let created = sam.handle_line("SESSION CREATE STYLE=STREAM ID=transient");
    assert!(
        created.starts_with("SESSION STATUS RESULT=OK DESTINATION="),
        "{created}"
    );
    let transient_dest = sam.session_destination("transient").unwrap().to_owned();
    assert!(
        sam.handle_line(&format!(
            "SESSION CREATE STYLE=RAW ID=dup DESTINATION={transient_dest}"
        ))
        .contains("DUPLICATED_DEST")
    );
    // Option validation: malformed known values fail; valid options are retained.
    for line in [
        format!("SESSION CREATE STYLE=STREAM ID=bad1 DESTINATION={dest} FROM_PORT=70000"),
        format!("SESSION CREATE STYLE=STREAM ID=bad2 DESTINATION={dest} HOST=not-an-ip"),
        format!("SESSION CREATE STYLE=STREAM ID=bad3 DESTINATION={dest} I2CP.leaseSetType=1"),
        format!("SESSION CREATE STYLE=STREAM ID=bad4 DESTINATION={dest} SILENT=maybe"),
        format!("SESSION CREATE STYLE=DATAGRAM ID=bad5 DESTINATION={dest} HOST=127.0.0.1"),
        format!("SESSION CREATE STYLE=DATAGRAM ID=bad6 DESTINATION={dest} PORT=0"),
    ] {
        let reply = sam.handle_line(&line);
        assert!(
            reply.contains("I2P_ERROR"),
            "expected error for {line}, got {reply}"
        );
    }
    let good = format!(
        "SESSION CREATE STYLE=STREAM ID=opts DESTINATION={} I2CP.leaseSetType=5 I2CP.leaseSetEncType=4,0 SILENT=false",
        destination()
    );
    assert!(
        sam.handle_line(&good)
            .starts_with("SESSION STATUS RESULT=OK")
    );
    let options = sam.session_options("opts").unwrap();
    assert_eq!(
        options.get("I2CP.LEASESETTYPE").map(String::as_str),
        Some("5")
    );
    assert_eq!(
        options.get("I2CP.LEASESETENCTYPE").map(String::as_str),
        Some("4,0")
    );
    assert_eq!(options.get("SILENT").map(String::as_str), Some("false"));

    // Master + subsession, inherited destination, remove master removes subsessions.
    let master_dest = destination();
    assert!(
        sam.handle_line(&format!(
            "SESSION CREATE STYLE=MASTER ID=master DESTINATION={master_dest}"
        ))
        .starts_with("SESSION STATUS RESULT=OK")
    );
    assert!(
        sam.handle_line(
            "SESSION ADD STYLE=DATAGRAM2 ID=sub HOST=127.0.0.1 PORT=9999 FROM_PORT=3 TO_PORT=4"
        )
        .starts_with("SESSION STATUS RESULT=OK")
    );
    let info = sam.session_info("sub").unwrap();
    assert_eq!(info.style, Style::Datagram(2));
    assert_eq!(info.master.as_deref(), Some("master"));
    assert_eq!(sam.session_destination("sub"), Some(master_dest.as_str()));
    assert!(
        sam.handle_line("NAMING LOOKUP NAME=ME")
            .starts_with("NAMING REPLY RESULT=OK NAME=ME")
    );
    assert!(
        sam.handle_line("SESSION REMOVE ID=master")
            .contains("RESULT=OK")
    );
    assert_eq!(sam.sessions(), 2); // transient and opts remain; master + sub removed

    // STREAM CONNECT resolves hostnames and supports SILENT=true.
    assert!(
        sam.handle_line("STREAM CONNECT ID=opts DESTINATION=example.i2p")
            .starts_with("STREAM STATUS RESULT=OK")
    );
    assert_eq!(
        sam.handle_line("STREAM CONNECT ID=opts DESTINATION=missing.i2p"),
        "STREAM STATUS RESULT=INVALID_KEY"
    );
    assert_eq!(
        sam.handle_line("STREAM CONNECT ID=opts DESTINATION=example.i2p SILENT=true"),
        ""
    );
    let mut framed = SamServer::new(AddressBook::new());
    framed.handle_line("HELLO VERSION MIN=3.3 MAX=3.3");
    let transient = framed.handle_line("SESSION CREATE STYLE=STREAM ID=t");
    assert!(transient.starts_with("SESSION STATUS RESULT=OK"));
    assert!(
        framed
            .feed(b"STREAM ACCEPT ID=t SILENT=true\nPING works\n")
            .unwrap()
            .iter()
            .all(|line| !line.is_empty())
    );

    // DEST GENERATE validates signature/crypto type and returns real key material.
    let generated = sam
        .handle_line("DEST GENERATE SIGNATURE_TYPE=EdDSA_SHA512_Ed25519 CRYPTO_TYPE=ECIES_X25519");
    assert!(
        generated.starts_with("DEST REPLY RESULT=OK PUB="),
        "{generated}"
    );
    assert!(generated.contains(" PRIV=") && !generated.contains("PRIV=0 "));
    assert!(
        sam.handle_line("DEST GENERATE SIGNATURE_TYPE=0")
            .contains("UNSUPPORTED_SIGNATURE_TYPE")
    );
    assert!(
        sam.handle_line("DEST GENERATE CRYPTO_TYPE=1")
            .contains("UNSUPPORTED_CRYPTO_TYPE")
    );
}
