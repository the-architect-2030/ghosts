use ghosts_i2p::nat::{
    NatError, PortProtocol,
    natpmp::{
        ExternalAddress, NatPmpClient, NatPmpResponse, NatPmpTransport, OPCODE_EXTERNAL_ADDRESS,
        OPCODE_MAP_TCP, OPCODE_MAP_UDP, encode_external_request, encode_map_request,
        parse_response,
    },
    parse_default_ipv4_gateway,
    upnp::{
        HttpReply, MAX_DESCRIPTION, MappingSpec, TcpUpnpTransport, UpnpLocation, UpnpManager,
        UpnpTransport, build_add_port_mapping, build_delete_port_mapping, build_get_external_ip,
        build_ssdp_search, parse_device_description, parse_external_ip_response,
        parse_ssdp_response, parse_xml, validate_location,
    },
};
use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

const SOURCE: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
const SSD: &[u8] = b"HTTP/1.1 200 OK\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:2\r\nUSN: uuid:test::urn:schemas-upnp-org:device:InternetGatewayDevice:2\r\nLOCATION: http://192.168.1.1:5000/rootDesc.xml\r\n\r\n";
const DESC: &str = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
 <device>
  <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:2</deviceType>
  <serviceList>
   <service>
    <serviceType>urn:schemas-upnp-org:service:WANIPConnection:2</serviceType>
    <controlURL>/ctl/IPConn</controlURL>
   </service>
  </serviceList>
 </device>
</root>"#;

fn external_soap(ip: &str) -> Vec<u8> {
    format!(
        "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><u:GetExternalIPAddressResponse xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:2\"><NewExternalIPAddress>{ip}</NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>"
    )
    .into_bytes()
}
fn empty_soap() -> Vec<u8> {
    b"<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><u:AddPortMappingResponse xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:2\"/></s:Body></s:Envelope>".to_vec()
}
fn fault(code: u16) -> Vec<u8> {
    format!(
        "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><s:Fault><detail><UPnPError xmlns=\"urn:schemas-upnp-org:control-1-0\"><errorCode>{code}</errorCode><errorDescription>err</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>"
    )
    .into_bytes()
}

struct FakeUpnp {
    get: Option<HttpReply>,
    posts: VecDeque<Result<HttpReply, NatError>>,
    get_calls: Vec<UpnpLocation>,
    post_calls: Vec<(String, Vec<u8>)>,
}
impl FakeUpnp {
    fn new(get: Option<HttpReply>, posts: Vec<Result<HttpReply, NatError>>) -> Self {
        Self {
            get,
            posts: posts.into(),
            get_calls: Vec::new(),
            post_calls: Vec::new(),
        }
    }
    fn ok(body: Vec<u8>) -> Result<HttpReply, NatError> {
        Ok(HttpReply { status: 200, body })
    }
    fn soap_fault(code: u16) -> Result<HttpReply, NatError> {
        Ok(HttpReply {
            status: 500,
            body: fault(code),
        })
    }
}
impl UpnpTransport for FakeUpnp {
    fn get(&mut self, url: &UpnpLocation, _max_bytes: usize) -> Result<HttpReply, NatError> {
        self.get_calls.push(url.clone());
        self.get.take().ok_or(NatError::GatewayUnavailable)
    }
    fn post(
        &mut self,
        _url: &UpnpLocation,
        soap_action: &str,
        body: &[u8],
        _max_bytes: usize,
    ) -> Result<HttpReply, NatError> {
        self.post_calls
            .push((soap_action.to_owned(), body.to_vec()));
        self.posts
            .pop_front()
            .unwrap_or(Err(NatError::GatewayUnavailable))
    }
}

fn configured_manager(fake: &mut FakeUpnp) -> UpnpManager {
    let mut manager = UpnpManager::with_max_lease(60).unwrap();
    manager.ingest_ssdp(SSD, SOURCE, 0).unwrap();
    fake.get = Some(HttpReply {
        status: 200,
        body: DESC.as_bytes().to_vec(),
    });
    manager.probe(fake).unwrap();
    assert_eq!(manager.device().unwrap().control_url.path, "/ctl/IPConn");
    assert_eq!(manager.device().unwrap().control_url.port, 5000);
    manager
}

#[test]
fn ssdp_and_location_validation_reject_ssrf_and_malformed_xml() {
    let parsed = parse_ssdp_response(SSD, SOURCE).unwrap();
    assert_eq!(parsed.location.host, SOURCE);
    assert_eq!(parsed.location.port, 5000);
    assert_eq!(parsed.location.path, "/rootDesc.xml");
    assert_eq!(
        validate_location("http://192.168.1.1/desc.xml", SOURCE)
            .unwrap()
            .port,
        80
    );
    assert_eq!(
        validate_location("http://192.168.1.2/desc.xml", SOURCE).unwrap_err(),
        NatError::HostMismatch
    );
    assert_eq!(
        validate_location("http://127.0.0.1/desc.xml", SOURCE).unwrap_err(),
        NatError::HostMismatch
    );
    assert_eq!(
        validate_location(
            "http://8.8.8.8/desc.xml",
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))
        )
        .unwrap_err(),
        NatError::NotPrivateGateway
    );
    assert_eq!(
        validate_location("https://192.168.1.1/x", SOURCE).unwrap_err(),
        NatError::Malformed
    );
    assert_eq!(
        validate_location("http://u:p@192.168.1.1/x", SOURCE).unwrap_err(),
        NatError::Malformed
    );
    assert_eq!(
        validate_location("http://192.168.1.1/../x", SOURCE).unwrap_err(),
        NatError::Malformed
    );
    let bad_location = b"HTTP/1.1 200 OK\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nUSN: x\r\nLOCATION: http://192.168.1.2/desc.xml\r\n\r\n";
    assert_eq!(
        parse_ssdp_response(bad_location, SOURCE).unwrap_err(),
        NatError::HostMismatch
    );
    assert!(parse_ssdp_response(&[0u8; 9000], SOURCE).is_err());
    assert!(parse_ssdp_response(b"HTTP/1.1 404 No\r\n\r\n", SOURCE).is_err());
    assert!(
        parse_ssdp_response(
            b"HTTP/1.1 200 OK\r\nST: other\r\nUSN: x\r\nLOCATION: http://192.168.1.1/x\r\n\r\n",
            SOURCE
        )
        .is_err()
    );
    let search = build_ssdp_search("urn:schemas-upnp-org:device:InternetGatewayDevice:2").unwrap();
    assert!(String::from_utf8_lossy(&search).starts_with("M-SEARCH * HTTP/1.1\r\n"));
    assert!(build_ssdp_search("bad\r\n").is_err());

    // XML parser bounds/XXE/DTD rejection and malformed nesting.
    assert!(parse_xml(b"<root><a></root>").is_err());
    assert!(parse_xml(b"<!DOCTYPE x [<!ENTITY y SYSTEM 'file:///etc/passwd'>]><root/>").is_err());
    assert!(parse_xml(b"<root>&unknown;</root>").is_err());
    assert!(parse_xml(format!("<root>{}</root>", "x".repeat(MAX_DESCRIPTION)).as_bytes()).is_err());
    let mut deep = String::new();
    for _ in 0..40 {
        deep.push_str("<a>");
    }
    deep.push('x');
    for _ in 0..40 {
        deep.push_str("</a>");
    }
    assert!(parse_xml(deep.as_bytes()).is_err());
    assert_eq!(
        parse_xml(b"<a x=\"1&amp;2\">hi</a>").unwrap().attr("x"),
        Some("1&2")
    );
    // Malicious/unusual descriptions rejected or ignored safely.
    assert!(parse_device_description(
        b"<root><device><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:2</serviceType><controlURL>http://192.168.1.9/ctl</controlURL></service></serviceList></device></root>",
        &UpnpLocation { host: SOURCE, port: 80, path: "/d".into() }
    )
    .is_err());
    assert!(
        parse_device_description(
            b"<!DOCTYPE root><root/>",
            &UpnpLocation {
                host: SOURCE,
                port: 80,
                path: "/d".into()
            }
        )
        .is_err()
    );
}

#[test]
fn upnp_soap_builders_and_parser() {
    let (action, body) = build_get_external_ip("urn:schemas-upnp-org:service:WANIPConnection:2");
    assert_eq!(
        action,
        "urn:schemas-upnp-org:service:WANIPConnection:2#GetExternalIPAddress"
    );
    assert!(String::from_utf8_lossy(&body).contains("GetExternalIPAddress"));
    let (action, body) = build_add_port_mapping(
        "urn:schemas-upnp-org:service:WANIPConnection:2",
        5000,
        Ipv4Addr::new(192, 168, 1, 20),
        6000,
        PortProtocol::Tcp,
        "a<b&c",
        120,
    )
    .unwrap();
    assert!(action.ends_with("#AddPortMapping"));
    let text = String::from_utf8_lossy(&body);
    assert!(text.contains("<NewExternalPort>5000</NewExternalPort>"));
    assert!(text.contains("<NewProtocol>TCP</NewProtocol>"));
    assert!(text.contains("<NewPortMappingDescription>a&lt;b&amp;c</NewPortMappingDescription>"));
    assert!(
        build_add_port_mapping("s", 0, Ipv4Addr::LOCALHOST, 1, PortProtocol::Tcp, "x", 1).is_err()
    );
    assert!(
        build_delete_port_mapping("s", 5000, PortProtocol::Udp)
            .unwrap()
            .1
            .windows(5)
            .any(|w| w == b"UDP</")
    );
    assert_eq!(
        parse_external_ip_response(&external_soap("203.0.113.7")).unwrap(),
        Ipv4Addr::new(203, 0, 113, 7)
    );
    assert!(parse_external_ip_response(&external_soap("0.0.0.0")).is_err());
    assert!(parse_external_ip_response(&external_soap("not-an-ip")).is_err());
    assert!(parse_external_ip_response(&fault(501)).is_err());
}

#[test]
fn upnp_mapping_lifecycle_external_change_renewal_and_cleanup() {
    let mut fake = FakeUpnp::new(
        None,
        vec![
            FakeUpnp::ok(external_soap("203.0.113.7")),
            FakeUpnp::ok(empty_soap()),
            FakeUpnp::ok(empty_soap()),
            FakeUpnp::ok(external_soap("203.0.113.8")),
            FakeUpnp::soap_fault(714),
        ],
    );
    let mut manager = configured_manager(&mut fake);
    assert_eq!(
        manager.refresh_external_ip(&mut fake, 1_000).unwrap(),
        Ipv4Addr::new(203, 0, 113, 7)
    );
    assert!(!manager.take_external_changed());
    let spec = MappingSpec {
        external_port: 5000,
        internal_client: Ipv4Addr::new(192, 168, 1, 20),
        internal_port: 6000,
        protocol: PortProtocol::Tcp,
        description: "ghosts-i2p".into(),
        lease_secs: 600,
    };
    manager
        .ensure_mapping(&mut fake, spec.clone(), 1_000)
        .unwrap();
    assert_eq!(manager.mappings().count(), 1);
    let mapping = manager.mappings().next().unwrap();
    assert_eq!(mapping.spec.lease_secs, 60); // capped
    assert_eq!(mapping.expires_at_ms, 61_000);
    // Before half-lease, no renewal request is sent.
    let posts_before = fake.post_calls.len();
    manager
        .ensure_mapping(&mut fake, spec.clone(), 20_000)
        .unwrap();
    assert_eq!(fake.post_calls.len(), posts_before);
    // At half-lease, renew.
    manager
        .ensure_mapping(&mut fake, spec.clone(), 31_000)
        .unwrap();
    assert_eq!(fake.post_calls.len(), posts_before + 1);
    // External address change is reported once.
    assert_eq!(
        manager.refresh_external_ip(&mut fake, 32_000).unwrap(),
        Ipv4Addr::new(203, 0, 113, 8)
    );
    assert!(manager.take_external_changed());
    assert!(!manager.take_external_changed());
    // Gateway 714 on delete is treated as already gone.
    manager
        .remove_mapping(&mut fake, 5000, PortProtocol::Tcp)
        .unwrap();
    assert_eq!(manager.mappings().count(), 0);
    // A 501 gateway error retains the mapping; shutdown still clears locally.
    fake.posts.push_back(FakeUpnp::ok(empty_soap()));
    manager
        .ensure_mapping(&mut fake, spec.clone(), 40_000)
        .unwrap();
    fake.posts.push_back(FakeUpnp::soap_fault(501));
    assert_eq!(
        manager
            .remove_mapping(&mut fake, 5000, PortProtocol::Tcp)
            .unwrap_err(),
        NatError::Soap(501)
    );
    assert_eq!(manager.mappings().count(), 1);
    fake.posts.push_back(FakeUpnp::soap_fault(501));
    assert_eq!(
        manager.shutdown(&mut fake).unwrap_err(),
        NatError::Soap(501)
    );
    assert_eq!(manager.mappings().count(), 0);
    assert_eq!(manager.external_ip(), None);
    // Transport refuses public/loopback destinations without touching sockets.
    let mut transport = TcpUpnpTransport::new(Duration::from_millis(10));
    assert_eq!(
        transport
            .get(
                &UpnpLocation {
                    host: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
                    port: 80,
                    path: "/".into()
                },
                1024
            )
            .unwrap_err(),
        NatError::NotPrivateGateway
    );
}

#[derive(Default)]
struct FakePmp {
    responses: VecDeque<Result<Vec<u8>, NatError>>,
    calls: Vec<(Ipv4Addr, Vec<u8>)>,
}
impl NatPmpTransport for FakePmp {
    fn exchange(&mut self, gateway: Ipv4Addr, request: &[u8]) -> Result<Vec<u8>, NatError> {
        self.calls.push((gateway, request.to_vec()));
        self.responses
            .pop_front()
            .unwrap_or(Err(NatError::Transport))
    }
}
fn pmp_external(epoch: u32, ip: [u8; 4]) -> Vec<u8> {
    let mut out = vec![0, 128, 0, 0];
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(&ip);
    out
}
fn pmp_mapping(opcode: u8, epoch: u32, internal: u16, external: u16, lifetime: u32) -> Vec<u8> {
    let mut out = vec![0, opcode + 128, 0, 0];
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(&internal.to_be_bytes());
    out.extend_from_slice(&external.to_be_bytes());
    out.extend_from_slice(&lifetime.to_be_bytes());
    out
}
fn pmp_error(opcode: u8, code: u16) -> Vec<u8> {
    let mut out = vec![0, opcode + 128];
    out.extend_from_slice(&code.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out
}

#[test]
fn natpmp_codecs_and_result_errors() {
    assert_eq!(encode_external_request(), [0, 0]);
    let map = encode_map_request(PortProtocol::Tcp, 4000, 0, 120).unwrap();
    assert_eq!(
        map,
        [0, OPCODE_MAP_TCP, 0, 0, 0x0f, 0xa0, 0, 0, 0, 0, 0, 120]
    );
    let udp = encode_map_request(PortProtocol::Udp, 1, 2, 0).unwrap();
    assert_eq!(udp[1], OPCODE_MAP_UDP);
    assert!(encode_map_request(PortProtocol::Tcp, 0, 1, 1).is_err());
    assert!(encode_map_request(PortProtocol::Tcp, 1, 1, u32::MAX).is_err());
    assert_eq!(
        parse_response(OPCODE_EXTERNAL_ADDRESS, &pmp_external(9, [198, 51, 100, 5])).unwrap(),
        NatPmpResponse::External(ExternalAddress {
            epoch: 9,
            address: Ipv4Addr::new(198, 51, 100, 5)
        })
    );
    let parsed = parse_response(
        OPCODE_MAP_UDP,
        &pmp_mapping(OPCODE_MAP_UDP, 9, 4000, 4500, 60),
    )
    .unwrap();
    assert!(
        matches!(parsed, NatPmpResponse::Mapping(m) if m.external_port == 4500 && m.lifetime_secs == 60)
    );
    assert_eq!(
        parse_response(
            OPCODE_EXTERNAL_ADDRESS,
            &pmp_error(OPCODE_EXTERNAL_ADDRESS, 1)
        )
        .unwrap_err(),
        NatError::UnsupportedVersion
    );
    for (code, expected) in [
        (2, NatError::Refused),
        (3, NatError::NetworkFailure),
        (4, NatError::OutOfResources),
        (5, NatError::UnsupportedOpcode),
        (99, NatError::Malformed),
    ] {
        assert_eq!(
            parse_response(
                OPCODE_EXTERNAL_ADDRESS,
                &pmp_error(OPCODE_EXTERNAL_ADDRESS, code)
            )
            .unwrap_err(),
            expected
        );
    }
    assert!(parse_response(OPCODE_EXTERNAL_ADDRESS, &[1, 128, 0, 0]).is_err());
    assert!(
        parse_response(
            OPCODE_EXTERNAL_ADDRESS,
            &[0, 129, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4]
        )
        .is_err()
    );
    assert!(
        parse_response(
            OPCODE_EXTERNAL_ADDRESS,
            &[0, 128, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        )
        .is_err()
    );
    assert!(
        parse_response(
            OPCODE_EXTERNAL_ADDRESS,
            &pmp_external(1, [1, 2, 3, 4])[..11]
        )
        .is_err()
    );
    assert!(parse_response(OPCODE_MAP_UDP, &pmp_mapping(OPCODE_MAP_UDP, 1, 0, 2, 1)).is_err());
    let too_long = [0u8; 70];
    assert_eq!(
        parse_response(OPCODE_EXTERNAL_ADDRESS, &too_long).unwrap_err(),
        NatError::Bounded
    );
}

#[test]
fn natpmp_client_lifecycle_epoch_reset_renewal_and_cleanup() {
    let gateway = Ipv4Addr::new(192, 168, 1, 1);
    // Public/loopback gateway never consulted.
    let mut fake = FakePmp::default();
    let mut client = NatPmpClient::with_max_lifetime(60).unwrap();
    assert_eq!(
        client
            .discover(&mut fake, Ipv4Addr::new(8, 8, 8, 8), 0)
            .unwrap_err(),
        NatError::NotPrivateGateway
    );
    assert!(fake.calls.is_empty());
    assert_eq!(
        client
            .add_mapping(&mut fake, PortProtocol::Tcp, 4000, 0, 60, 0)
            .unwrap_err(),
        NatError::NotConfigured
    );
    fake.responses
        .push_back(Ok(pmp_external(10, [198, 51, 100, 5])));
    let info = client.discover(&mut fake, gateway, 1_000).unwrap();
    assert_eq!(info.address, Ipv4Addr::new(198, 51, 100, 5));
    assert_eq!(client.gateway(), Some(gateway));
    assert_eq!(client.epoch(), Some(10));
    assert_eq!(fake.calls[0].1, vec![0, 0]);
    assert!(!client.take_external_changed());
    // Add mapping with lifetime cap and gateway-selected external port.
    fake.responses
        .push_back(Ok(pmp_mapping(OPCODE_MAP_UDP, 10, 4000, 4500, 60)));
    let port = client
        .add_mapping(&mut fake, PortProtocol::Udp, 4000, 0, 500, 10_000)
        .unwrap();
    assert_eq!(port, 4500);
    assert_eq!(client.mappings().count(), 1);
    assert_eq!(client.mappings().next().unwrap().expires_at_ms, 70_000);
    let request = &fake.calls.last().unwrap().1;
    assert_eq!(&request[8..12], &60u32.to_be_bytes()); // clamped to max
    assert_eq!(&request[6..8], &0u16.to_be_bytes());
    // Before half lease: no renewal.
    let calls = fake.calls.len();
    assert_eq!(client.renew_due(&mut fake, 20_000).unwrap(), 0);
    assert_eq!(fake.calls.len(), calls);
    // Half lease due: renew with explicit external port.
    fake.responses
        .push_back(Ok(pmp_mapping(OPCODE_MAP_UDP, 10, 4000, 4500, 60)));
    assert_eq!(client.renew_due(&mut fake, 40_000).unwrap(), 1);
    let request = &fake.calls.last().unwrap().1;
    assert_eq!(&request[6..8], &4500u16.to_be_bytes());
    // Failed renewal restores previous mapping.
    fake.responses.push_back(Err(NatError::NetworkFailure));
    assert_eq!(
        client.renew_due(&mut fake, 70_000).unwrap_err(),
        NatError::NetworkFailure
    );
    assert_eq!(client.mappings().count(), 1);
    // External change flag and epoch change clearing stale mappings.
    fake.responses
        .push_back(Ok(pmp_external(10, [198, 51, 100, 6])));
    assert_eq!(
        client.discover(&mut fake, gateway, 71_000).unwrap().epoch,
        10
    );
    assert!(client.take_external_changed());
    fake.responses
        .push_back(Ok(pmp_external(11, [198, 51, 100, 6])));
    client.discover(&mut fake, gateway, 72_000).unwrap();
    assert_eq!(client.epoch(), Some(11));
    assert_eq!(client.mappings().count(), 0);
    // Delete sends lifetime 0 and removes mapping; failure keeps it.
    fake.responses
        .push_back(Ok(pmp_mapping(OPCODE_MAP_TCP, 11, 5000, 5001, 60)));
    client
        .add_mapping(&mut fake, PortProtocol::Tcp, 5000, 5001, 60, 80_000)
        .unwrap();
    fake.responses.push_back(Ok(pmp_error(OPCODE_MAP_TCP, 2)));
    assert_eq!(
        client
            .delete_mapping(&mut fake, PortProtocol::Tcp, 5001)
            .unwrap_err(),
        NatError::Refused
    );
    assert_eq!(client.mappings().count(), 1);
    fake.responses
        .push_back(Ok(pmp_mapping(OPCODE_MAP_TCP, 11, 5000, 5001, 0)));
    client
        .delete_mapping(&mut fake, PortProtocol::Tcp, 5001)
        .unwrap();
    assert_eq!(client.mappings().count(), 0);
    assert_eq!(&fake.calls.last().unwrap().1[8..12], &0u32.to_be_bytes());
    // Shutdown attempts cleanup for every mapping and clears even on error.
    fake.responses
        .push_back(Ok(pmp_mapping(OPCODE_MAP_UDP, 11, 4000, 4500, 60)));
    fake.responses
        .push_back(Ok(pmp_mapping(OPCODE_MAP_TCP, 11, 5000, 5001, 60)));
    client
        .add_mapping(&mut fake, PortProtocol::Udp, 4000, 4500, 60, 90_000)
        .unwrap();
    client
        .add_mapping(&mut fake, PortProtocol::Tcp, 5000, 5001, 60, 90_000)
        .unwrap();
    assert_eq!(client.mappings().count(), 2);
    fake.responses.push_back(Ok(pmp_error(OPCODE_MAP_TCP, 3)));
    fake.responses
        .push_back(Ok(pmp_mapping(OPCODE_MAP_UDP, 11, 4000, 4500, 0)));
    assert_eq!(
        client.shutdown(&mut fake).unwrap_err(),
        NatError::NetworkFailure
    );
    assert_eq!(client.mappings().count(), 0);
    assert_eq!(client.external_ip(), None);
}

#[test]
fn default_route_gateway_parser_is_bounded_and_private_only() {
    let header =
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n";
    let table = format!(
        "{header}eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\neth1\t0001A8C0\t0000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"
    );
    assert_eq!(
        parse_default_ipv4_gateway(&table),
        Some(Ipv4Addr::new(192, 168, 1, 1))
    );
    let public_gateway =
        format!("{header}eth0\t00000000\t08080808\t0003\t0\t0\t100\t00000000\t0\t0\t0\n");
    assert_eq!(parse_default_ipv4_gateway(&public_gateway), None);
    let down = format!("{header}eth0\t00000000\t0101A8C0\t0002\t0\t0\t100\t00000000\t0\t0\t0\n");
    assert_eq!(parse_default_ipv4_gateway(&down), None);
    assert_eq!(parse_default_ipv4_gateway("not a route table"), None);
}
