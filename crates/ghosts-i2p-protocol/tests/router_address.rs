use ghosts_i2p_core::time::Timestamp;
use ghosts_i2p_protocol::router_info::{Address, AddressError as Error, Transport, TransportKeys};

const NOW: Timestamp = Timestamp::from_millis(100_000);
const KEY: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
const IV: &str = "AgICAgICAgICAgICAgICAg==";

fn ntcp() -> Address<'static> {
    Address {
        cost: 5,
        expires: Timestamp::from_millis(0),
        transport: Transport::Ntcp2,
        options: [
            ("host", "8.8.8.8"),
            ("port", "65535"),
            ("s", KEY),
            ("i", IV),
        ]
        .into(),
    }
}

fn ssu() -> Address<'static> {
    Address {
        cost: 7,
        expires: Timestamp::from_millis(100_001),
        transport: Transport::Ssu2,
        options: [
            ("v", "2"),
            ("caps", "46BC"),
            ("s", KEY),
            ("i", KEY),
            ("mtu", "1280"),
        ]
        .into(),
    }
}

#[test]
fn direct_and_unpublished_are_distinct() {
    let mut a = ntcp();
    let checked = a.check(NOW).unwrap();
    assert_eq!(checked.endpoint.unwrap().port(), 65535);
    assert_eq!(checked.static_key, [1; 32]);
    assert!(checked.caps.ipv4 && !checked.caps.ipv6);
    let TransportKeys::Ntcp2 { iv } = checked.keys else {
        panic!()
    };
    assert_eq!(iv, Some([2; 16]));
    a.options.remove("host");
    assert_eq!(a.check(NOW).err(), Some(Error::IncompleteEndpoint));
    a.options.remove("port");
    assert_eq!(a.check(NOW).err(), Some(Error::Iv));
    a.options.remove("i");
    let unpublished = a.check(NOW).unwrap();
    assert!(unpublished.endpoint.is_none() && unpublished.caps.ipv4);
    a.options.insert("caps", "6");
    let caps = a.check(NOW).unwrap().caps;
    assert!(!caps.ipv4 && caps.ipv6);
}

#[test]
fn no_dns_or_reserved_endpoints() {
    let mut a = ntcp();
    for host in [
        "localhost",
        "0.0.0.0",
        "127.0.0.1",
        "10.0.0.1",
        "100.127.255.255",
        "172.31.1.1",
        "169.254.0.1",
        "192.168.0.1",
        "192.0.2.1",
        "198.19.255.255",
        "224.0.0.1",
        "::1",
        "::ffff:8.8.8.8",
        "fe80::1",
        "2001:db8::1",
        "fc00::1",
        "ff02::1",
        "2002:7f00:1::",
    ] {
        a.options.insert("host", host);
        assert_eq!(a.check(NOW).err(), Some(Error::Host), "{host}");
    }
    a.options.insert("host", "2001:4860:4860::8888");
    assert!(a.check(NOW).unwrap().caps.ipv6);
    // Yggdrasil mesh IPv6 addresses (0x02xx/0x03xx first octet) are accepted
    // as public mesh endpoints under the default reserved-range policy.
    for host in ["200::1", "324:71e:281a:9ed3::ace", "301:65b9:c7cd:9a36::1"] {
        a.options.insert("host", host);
        let checked = a.check(NOW).unwrap();
        assert_eq!(checked.endpoint.unwrap().ip().to_string(), host);
        assert!(checked.caps.ipv6);
    }
    let mut local = ntcp();
    for host in [
        "127.0.0.1",
        "10.0.0.1",
        "192.168.1.1",
        "::1",
        "fe80::1",
        "2001:db8::1",
    ] {
        local.options.insert("host", host);
        assert_eq!(local.check(NOW).err(), Some(Error::Host), "{host}");
        let checked = local.check_with_reserved_policy(NOW, false).unwrap();
        assert_eq!(checked.endpoint.unwrap().ip().to_string(), host);
    }
    for host in ["0.0.0.0", "255.255.255.255", "224.0.0.1", "::", "ff02::1"] {
        local.options.insert("host", host);
        assert_eq!(
            local.check_with_reserved_policy(NOW, false).err(),
            Some(Error::Host),
            "{host}"
        );
    }
    local.options.insert("host", "not-an-ip");
    assert_eq!(
        local.check_with_reserved_policy(NOW, false).err(),
        Some(Error::Host)
    );
    for port in ["0", "+1", " 80", "80x", "65536", ""] {
        a.options.insert("port", port);
        assert_eq!(a.check(NOW).err(), Some(Error::Port));
    }
}

#[test]
fn version_keys_style_and_expiry() {
    let mut a = ssu();
    assert_eq!(a.check(a.expires).err(), Some(Error::Expired));
    a.options.remove("v");
    assert_eq!(a.check(NOW).err(), Some(Error::Version));
    a.transport = Transport::Unknown("SSU2x");
    assert_eq!(a.check(NOW).err(), Some(Error::UnsupportedTransport));
    for (name, value, error) in [
        ("s", "bad", Error::StaticKey),
        ("s", IV, Error::StaticKey),
        (
            "s",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            Error::StaticKey,
        ),
        (
            "s",
            "~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~8=",
            Error::StaticKey,
        ),
        ("i", IV, Error::IntroKey),
        ("mtu", "1279", Error::Mtu),
        ("mtu", "1501", Error::Mtu),
        ("v", "2,3", Error::Version),
        ("caps", "BC", Error::InvalidCapabilities),
    ] {
        let mut a = ssu();
        a.options.insert(name, value);
        assert_eq!(a.check(NOW).err(), Some(error));
    }
}

#[test]
fn bounded_introducers_ignore_expired_and_reject_partial_slots() {
    let mut a = ssu();
    a.options.extend([
        ("itag0", "123"),
        ("ih0", KEY),
        ("iexp0", "100"),
        ("itag9", "456"),
        ("ih9", KEY),
        ("iexp9", "101"),
    ]);
    let checked = a.check(NOW).unwrap();
    assert!(checked.endpoint.is_none());
    assert!(checked.caps.testing && checked.caps.introducer);
    let TransportKeys::Ssu2 {
        intro_key,
        mtu,
        introducers,
    } = checked.keys
    else {
        panic!()
    };
    assert_eq!(intro_key, [1; 32]);
    assert_eq!(mtu, Some(1280));
    assert_eq!(introducers.len(), 1);
    assert_eq!(introducers[0].tag, 456);
    assert_eq!(introducers[0].expires.millis(), 101000);
    for (key, value) in [
        ("itag9", "0"),
        ("ih9", "x"),
        ("iexp9", "4294967296"),
        ("itag10", "1"),
        ("ih3", KEY),
    ] {
        let mut b = ssu();
        b.options = a.options.clone();
        b.options.insert(key, value);
        assert_eq!(b.check(NOW).err(), Some(Error::Introducer));
    }
}
