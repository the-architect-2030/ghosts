use ghosts_client::{
    address_book::AddressBook,
    sam::{Error, MAX_LINE, SamServer, SendKind, Style, parse_send},
};
use ghosts_core::encoding::{Limits, base64_encode};
use ghosts_protocol::identity::{KeyRole, PrivateKeys};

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
    let master = format!("SESSION CREATE STYLE=MASTER ID=master DESTINATION={dest}");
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
    let raw = format!("SESSION CREATE STYLE=RAW ID=raw1 DESTINATION={dest}");
    assert!(
        sam.handle_line(&raw)
            .starts_with("SESSION STATUS RESULT=OK")
    );
    assert_eq!(sam.session_style("raw1"), Some(Style::Raw));
    let datagram = format!("SESSION CREATE STYLE=DATAGRAM2 ID=dg1 DESTINATION={dest}");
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
