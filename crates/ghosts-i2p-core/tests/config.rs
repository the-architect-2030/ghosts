use ghosts_i2p_core::config::*;

fn load(text: &str, args: &[&str]) -> Result<RouterConfig, ConfigError> {
    RouterConfig::load(text, args, ParseLimits::default())
}

#[test]
fn defaults_and_cli_over_file_precedence_are_explicit_and_offline() {
    let defaults = load("", &[]).unwrap();
    assert!(defaults.conf.is_none());
    assert!(defaults.family.is_empty());
    assert!(!defaults.service && defaults.reservedrange && !defaults.insomnia);
    assert_eq!(defaults.close_action, "ask");
    assert!(defaults.openbsd_pledge_file.is_none() && defaults.openbsd_unveil_file.is_none());
    assert!(defaults.openbsd_unveil_enabled && defaults.openbsd_pledge_enabled);
    assert!(!defaults.unix_handle_sigtstp && defaults.floodfill);
    assert!(defaults.host.is_none() && defaults.address4.is_none());
    assert!(defaults.ifname.is_none() && defaults.ifname4.is_none() && defaults.ifname6.is_none());
    assert!(defaults.address6.is_none());
    assert!(defaults.nat && !defaults.stan && !defaults.daemon);
    assert!(defaults.tun_conf.is_none() && defaults.tunnels_dir.is_none());
    assert_eq!(
        (defaults.network_id, defaults.port, defaults.share),
        (2, 0, 100)
    );
    assert_eq!(DEFAULT_ROUTER_PORT, 51_777);
    assert!(defaults.ipv4 && !defaults.ipv6);
    assert_eq!(
        defaults.ntp_servers,
        DEFAULT_NTP_SERVERS
            .iter()
            .map(|server| (*server).to_owned())
            .collect::<Vec<_>>()
    );
    assert!(defaults.persist_profiles && defaults.persist_addressbook);
    assert_eq!(defaults.persist_netdb_interval_seconds, 60);
    assert!(!defaults.trust_enabled);
    assert!(!defaults.trust_hidden);
    assert!(defaults.trust_routers.is_empty());
    assert!(defaults.trust_family.is_empty());
    assert!(defaults.certs_dir.is_none());
    assert!(defaults.reseed_file.is_none());
    assert!(defaults.reseed_zipfile.is_none());
    assert!(defaults.reseed_proxy.is_none());
    assert_eq!(defaults.reseed_threshold, 25);
    assert_eq!(
        defaults.reseed_urls,
        DEFAULT_RESEED_URLS
            .iter()
            .map(|url| (*url).to_owned())
            .collect::<Vec<_>>()
    );
    assert_eq!(defaults.reseed_urls.len(), 19);
    assert_eq!(
        defaults.reseed_ygg_urls,
        DEFAULT_YGG_RESEED_URLS
            .iter()
            .map(|url| (*url).to_owned())
            .collect::<Vec<_>>()
    );
    assert_eq!(defaults.reseed_ygg_urls.len(), 4);
    assert!(!defaults.reseed_follow_redirects);
    assert!(!defaults.precomputation_elgamal);
    assert!(!defaults.meshnets_yggdrasil);
    assert!(defaults.meshnets_yggaddress.is_none());
    assert_eq!(defaults.log_destination, LogDestination::Default);
    assert!(defaults.log_file.is_none());
    assert!(!defaults.log_clftime);
    assert!(defaults.pid_file.is_none());
    assert!(!defaults.upnp_enabled);
    assert_eq!(defaults.upnp_name, "Ghosts-I2P");
    assert!(defaults.addressbook_enabled);
    assert_eq!(
        defaults.addressbook_default_url.as_deref(),
        Some(DEFAULT_ADDRESSBOOK_URL)
    );
    assert_eq!(
        defaults.addressbook_subscriptions,
        DEFAULT_ADDRESSBOOK_SUBSCRIPTIONS
            .iter()
            .map(|url| (*url).to_owned())
            .collect::<Vec<_>>()
    );
    assert!(defaults.addressbook_hostsfile.is_none());
    assert!(!defaults.sam_enabled);
    assert_eq!(defaults.sam_address.to_string(), "127.0.0.1");
    assert_eq!((defaults.sam_port, defaults.sam_udp_port), (17656, 0));
    assert!(!defaults.i2cp_enabled);
    assert_eq!(defaults.i2cp_address.to_string(), "127.0.0.1");
    assert_eq!(defaults.i2cp_port, 17654);
    assert!(defaults.sam_singlethread && defaults.i2cp_singlethread);
    assert_eq!(
        (defaults.i2cp_inbound_limit, defaults.i2cp_outbound_limit),
        (0, 0)
    );
    assert!(!defaults.i2pcontrol_enabled);
    assert_eq!(defaults.i2pcontrol_address.to_string(), "127.0.0.1");
    assert_eq!(defaults.i2pcontrol_port, 17650);
    assert_eq!(defaults.i2pcontrol_password, "itoopie");
    assert_eq!(
        defaults.i2pcontrol_cert,
        std::path::PathBuf::from("i2pcontrol.crt.pem")
    );
    assert_eq!(
        defaults.i2pcontrol_key,
        std::path::PathBuf::from("i2pcontrol.key.pem")
    );
    assert!(!defaults.http_enabled && !defaults.http_auth);
    assert_eq!(defaults.http_address.to_string(), "127.0.0.1");
    assert_eq!(defaults.http_port, 17070);
    assert_eq!(defaults.http_user, "i2pd");
    assert!(defaults.http_pass.is_empty());
    assert!(defaults.http_strict_headers);
    assert_eq!(defaults.http_hostname, "localhost");
    assert_eq!(defaults.http_webroot, "/");
    assert_eq!(defaults.http_lang, "english");
    assert!(!defaults.http_show_total_tcsr);
    assert_eq!(defaults.http_theme, "light");
    assert_eq!(defaults.httpproxy_keys, "transient-proxy");
    assert!(defaults.httpproxy_outproxy.is_none());
    for destination in [
        &defaults.httpproxy_destination,
        &defaults.socksproxy_destination,
    ] {
        assert_eq!(
            (
                destination.inbound.length,
                destination.outbound.length,
                destination.inbound.quantity,
                destination.outbound.quantity,
                destination.inbound.variance,
                destination.outbound.variance
            ),
            (3, 3, 5, 5, 0, 0)
        );
        assert_eq!(
            (destination.min_latency_ms, destination.max_latency_ms),
            (0, 0)
        );
        assert_eq!(
            (
                destination.max_outbound_speed,
                destination.max_inbound_speed
            ),
            (1_730_000_000, 1_730_000_000)
        );
        assert_eq!((destination.profile, destination.max_window), (1, 512));
    }
    assert!(!defaults.httpproxy_new_dest_on_resume);
    assert!(!defaults.socksproxy_new_dest_on_resume);
    assert_eq!(
        (
            defaults.httpproxy_close_idle_ms,
            defaults.socksproxy_close_idle_ms
        ),
        (0, 0)
    );
    assert_eq!(
        (
            defaults.shareddest_destination.inbound.length,
            defaults.shareddest_destination.outbound.length,
            defaults.shareddest_destination.inbound.quantity,
            defaults.shareddest_destination.outbound.quantity,
            defaults.shareddest_destination.profile
        ),
        (3, 3, 3, 3, 2)
    );
    assert_eq!(defaults.shareddest_lease_set_type, 3);
    assert_eq!(defaults.shareddest_lease_set_enc_type, "4,0");
    assert_eq!(defaults.socksproxy_keys, "transient-proxy");
    assert!(!defaults.socksproxy_outproxy_enabled);
    assert_eq!(defaults.socksproxy_outproxy, "127.0.0.1");
    assert_eq!(defaults.socksproxy_outproxy_port, 9050);
    assert_eq!(defaults.httpproxy_signaturetype, 7);
    assert_eq!(defaults.socksproxy_signaturetype, 7);
    assert_eq!(
        (
            defaults.httpproxy_lease_set_type,
            defaults.socksproxy_lease_set_type
        ),
        (3, 3)
    );
    assert_eq!(defaults.httpproxy_lease_set_enc_type, "4,0");
    assert_eq!(defaults.socksproxy_lease_set_enc_type, "4,0");
    assert!(defaults.httpproxy_lease_set_priv_key.is_empty());
    assert!(defaults.httpproxy_addresshelper);
    assert!(!defaults.httpproxy_senduseragent);
    assert!(defaults.socksproxy_lease_set_priv_key.is_empty());
    assert!(defaults.httpproxy_enabled && defaults.socksproxy_enabled);
    assert_eq!(defaults.httpproxy_address.to_string(), "127.0.0.1");
    assert_eq!(defaults.httpproxy_port, 14444);
    assert_eq!(defaults.socksproxy_address.to_string(), "127.0.0.1");
    assert_eq!(defaults.socksproxy_port, 14447);
    assert!(defaults.ntcp2_enabled && defaults.ntcp2_published);
    assert_eq!(defaults.ntcp2_port, 0);
    assert!(defaults.ntcp2_addressv6.is_unspecified());
    assert_eq!(defaults.ntcp2_version, 2);
    assert!(defaults.ntcp2_proxy.is_none());
    assert!(defaults.ssu2_proxy.is_none());
    assert!(defaults.ssu2_enabled && defaults.ssu2_published);
    assert_eq!(
        (defaults.ssu2_port, defaults.ssu2_mtu4, defaults.ssu2_mtu6),
        (0, 0, 0)
    );
    assert!(!defaults.ssu2_firewalled4 && !defaults.ssu2_firewalled6);
    assert_eq!(defaults.ssu2_version, 2);
    assert!(!defaults.notransit);
    assert_eq!(
        (defaults.limits_coresize, defaults.limits_openfiles),
        (0, 0)
    );
    assert_eq!(defaults.limits_zombies_micros, 0);
    assert_eq!(format_percent_micros(12_500_000), "12.5");
    assert_eq!(parse_percent_micros("100").unwrap(), 100_000_000);
    assert_eq!(parse_percent_micros("0.000001").unwrap(), 1);
    assert_eq!(defaults.max_transit_tunnels, 3_500);
    assert_eq!(
        (
            defaults.outbound_length,
            defaults.outbound_quantity,
            defaults.inbound_length,
            defaults.inbound_quantity
        ),
        (2, 3, 2, 3)
    );
    let config = load(
        "# comment\r\nport=1234\r\nloglevel=info\r\n[nettime]\r\nntpsyncinterval=48\r\n",
        &["--port=5678", "--ipv6", "--loglevel", "debug"],
    )
    .unwrap();
    assert_eq!(config.port, 5678);
    assert!(config.ipv6);
    assert_eq!(config.log_level, LogLevel::Debug);
    assert_eq!(config.ntp_interval_hours, 48);
    assert_eq!(load("port=not-a-number", &["--port=42"]).unwrap().port, 42);
    let network = load(
        "host=8.8.8.8\naddress4=127.0.0.1\nnat=false\nstan=true",
        &[],
    )
    .unwrap();
    assert_eq!(
        network.host,
        Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8)))
    );
    assert_eq!(
        network.address4,
        Some(std::net::Ipv4Addr::new(127, 0, 0, 1))
    );
    assert!(!network.nat && network.stan && !network.daemon);
    let daemon = load("daemon=true", &[]).unwrap();
    assert!(daemon.daemon);
    assert!(load("", &[]).unwrap().reload_requires_restart(&daemon));
    assert!(load("", &["--daemon"]).unwrap().daemon);
    assert!(load("", &[]).unwrap().reload_requires_restart(&network));
    let v6 = load("ipv4=false\nipv6=true\naddress6=::1\nhost=2001:db8::1", &[]).unwrap();
    assert_eq!(v6.address6, Some(std::net::Ipv6Addr::LOCALHOST));
    assert_eq!(
        v6.host,
        Some(std::net::IpAddr::V6("2001:db8::1".parse().unwrap()))
    );
    assert_eq!(load("host=\naddress4=\naddress6=", &[]).unwrap().host, None);
    let tunnels = load("tunconf=/tmp/tunnels.conf\ntunnelsdir=/tmp/tunnels.d", &[]).unwrap();
    assert_eq!(
        tunnels.tun_conf.as_deref(),
        Some(std::path::Path::new("/tmp/tunnels.conf"))
    );
    assert_eq!(
        tunnels.tunnels_dir.as_deref(),
        Some(std::path::Path::new("/tmp/tunnels.d"))
    );
    assert!(load("", &[]).unwrap().reload_requires_restart(&tunnels));
    let empty_tunnels = load("tunconf=\ntunnelsdir=", &[]).unwrap();
    assert!(empty_tunnels.tun_conf.is_none() && empty_tunnels.tunnels_dir.is_none());
    let interfaces = load("ifname=eth0\nifname4=ens3\nifname6=ens4", &[]).unwrap();
    assert_eq!(interfaces.ifname.as_deref(), Some("eth0"));
    assert_eq!(interfaces.ifname4.as_deref(), Some("ens3"));
    assert_eq!(interfaces.ifname6.as_deref(), Some("ens4"));
    assert!(load("", &[]).unwrap().reload_requires_restart(&interfaces));
    let cleared_interfaces = load("ifname=\nifname4=\nifname6=", &[]).unwrap();
    assert!(
        cleared_interfaces.ifname.is_none()
            && cleared_interfaces.ifname4.is_none()
            && cleared_interfaces.ifname6.is_none()
    );
    let ygg = load(
        "reseed.yggurls=http://[324:71e:281a:9ed3::ace]:7070/,http://[301:65b9:c7cd:9a36::1]:18801/",
        &[],
    )
    .unwrap();
    assert_eq!(ygg.reseed_ygg_urls.len(), 2);
    assert!(load("", &[]).unwrap().reload_requires_restart(&ygg));
    assert!(
        load("reseed.yggurls=", &[])
            .unwrap()
            .reseed_ygg_urls
            .is_empty()
    );
    let mesh = load("meshnets.yggdrasil=false\nmeshnets.yggaddress=324::1", &[]).unwrap();
    assert!(!mesh.meshnets_yggdrasil);
    assert_eq!(
        mesh.meshnets_yggaddress,
        Some("324::1".parse::<std::net::Ipv6Addr>().unwrap())
    );
    assert!(load("", &[]).unwrap().reload_requires_restart(&mesh));
    assert!(
        load("meshnets.yggaddress=", &[])
            .unwrap()
            .meshnets_yggaddress
            .is_none()
    );
    let general = load(
        "conf=/tmp/ghosts-i2p-main.conf\nfamily=\nservice=true\ninsomnia=true\nclose=minimize\nopenbsd.pledge_file=/tmp/pledge\nopenbsd.unveil_file=/tmp/unveil\nopenbsd.unveil_enabled=false\nopenbsd.pledge_enabled=false\nunix.handle_sigtstp=true\nfloodfill=false",
        &[],
    )
    .unwrap();
    assert_eq!(
        general.conf.as_deref(),
        Some(std::path::Path::new("/tmp/ghosts-i2p-main.conf"))
    );
    assert!(general.family.is_empty());
    assert!(general.service && general.insomnia);
    assert_eq!(general.close_action, "minimize");
    assert_eq!(
        general.openbsd_pledge_file.as_deref(),
        Some(std::path::Path::new("/tmp/pledge"))
    );
    assert_eq!(
        general.openbsd_unveil_file.as_deref(),
        Some(std::path::Path::new("/tmp/unveil"))
    );
    assert!(!general.openbsd_unveil_enabled && !general.openbsd_pledge_enabled);
    assert!(general.unix_handle_sigtstp && !general.floodfill);
    assert!(load("", &[]).unwrap().reload_requires_restart(&general));
    assert!(load("", &["--service"]).unwrap().service);
    assert!(load("", &["--insomnia"]).unwrap().insomnia);
    assert!(
        load("", &["--unix.handle_sigtstp"])
            .unwrap()
            .unix_handle_sigtstp
    );
    let local_range = load("reservedrange=false", &[]).unwrap();
    assert!(!local_range.reservedrange);
    assert!(load("", &[]).unwrap().reload_requires_restart(&local_range));
    assert!(!load("", &["--reservedrange=false"]).unwrap().reservedrange);
    assert!(
        !load("", &["--openbsd.pledge_enabled=false"])
            .unwrap()
            .openbsd_pledge_enabled
    );
    let cleared_general = load(
        "conf=\nopenbsd.pledge_file=\nopenbsd.unveil_file=\nclose=exit",
        &[],
    )
    .unwrap();
    assert!(cleared_general.conf.is_none());
    assert!(cleared_general.openbsd_pledge_file.is_none());
    assert!(cleared_general.openbsd_unveil_file.is_none());
    assert_eq!(cleared_general.close_action, "exit");
    let socks_compat = load(
        "socksproxy.outproxy.enabled=true\nsocksproxy.outproxy=proxy.example\nsocksproxy.outproxyport=1080",
        &[],
    )
    .unwrap();
    assert!(socks_compat.socksproxy_outproxy_enabled);
    assert!(
        load("", &["--socksproxy.outproxy.enabled"])
            .unwrap()
            .socksproxy_outproxy_enabled
    );
    assert_eq!(socks_compat.socksproxy_outproxy, "proxy.example");
    assert_eq!(socks_compat.socksproxy_outproxy_port, 1080);
    assert!(
        load("", &[])
            .unwrap()
            .reload_requires_restart(&socks_compat)
    );
    let compat = load(
        "trust.family=\nssu2.proxy=\nprecomputation.elgamal=false\nmeshnets.yggdrasil=false",
        &[],
    )
    .unwrap();
    assert!(compat.trust_family.is_empty());
    assert!(compat.ssu2_proxy.is_none());
    assert!(!compat.precomputation_elgamal);
    assert!(!compat.meshnets_yggdrasil);
    assert!(
        !load("", &["--precomputation.elgamal=false"])
            .unwrap()
            .precomputation_elgamal
    );
    assert!(
        !load("", &["--precomputation.elgamal", "false"])
            .unwrap()
            .precomputation_elgamal
    );
}

#[test]
fn every_catalog_option_has_an_explicit_status_and_deferred_options_fail() {
    let mut unique = std::collections::BTreeSet::new();
    for key in KNOWN_OPTIONS.lines() {
        assert!(unique.insert(key), "duplicate catalog key");
        let status = option_status(key);
        assert_ne!(status, OptionStatus::Unknown);
        if matches!(
            status,
            OptionStatus::Deferred | OptionStatus::DeprecatedRejected
        ) {
            assert_eq!(
                load(&format!("{key}=sentinel"), &[]).unwrap_err(),
                ConfigError::UnsupportedOption
            );
        }
    }
    assert_eq!(option_status("ssu2.typo"), OptionStatus::Unknown);
    assert_eq!(
        load("ssu2.typo=true", &[]).unwrap_err(),
        ConfigError::UnknownOption
    );
}

#[test]
fn invalid_typed_ranges_security_downgrades_and_unported_sync_are_rejected() {
    for text in [
        "port=65536",
        "host=not-an-ip",
        "ifname=bad name",
        "ifname=bad/name",
        "ifname=0123456789abcdef",
        "ifname4=bad:name",
        "ifname6=bad:name",
        "address4=::1",
        "address6=127.0.0.1",
        "address4=127.0.0.1\nipv4=false\nipv6=true",
        "address6=::1\nipv4=true\nipv6=true",
        "host=2001:db8::1\nipv6=false",
        "nat=yes",
        "stan=maybe",
        "service=yes",
        "reservedrange=yes",
        "insomnia=1",
        "close=hide",
        "close=EXIT",
        "openbsd.unveil_enabled=yes",
        "openbsd.pledge_enabled=0",
        "floodfill=yes",
        "unix.handle_sigtstp=maybe",
        "daemon=yes",
        "port=-1",
        "netid=0",
        "netid=256",
        "share=101",
        "share=NaN",
        "ipv4=false\nipv6=false",
        "ipv4=yes",
        "loglevel=verbose",
        "bandwidth=0",
        "bandwidth=-1",
        "datadir=",
        "nettime.ntpsyncinterval=0",
        "nettime.ntpsyncinterval=8761",
        "nettime.ntpservers=a,,b",
        "exploratory.outbound.length=0",
        "exploratory.outbound.length=9",
        "exploratory.inbound.length=0",
        "exploratory.inbound.quantity=17",
        "persist.netdbinterval=0",
        "persist.netdbinterval=14",
        "persist.netdbinterval=1801",
        "persist.netdbinterval=seconds",
        "persist.profiles=yes",
        "persist.addressbook=1",
        "trust.enabled=true",
        "trust.hidden=true",
        "trust.hidden=yes",
        "trust.enabled=true\ntrust.routers=not-base64",
        "trust.routers=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "trust.enabled=true\ntrust.routers=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=,AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
        "trust.enabled=true\ntrust.routers=AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=,AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
        "trust.routers=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=,",
        "limits.coresize=-1",
        "limits.coresize=4294967296",
        "limits.openfiles=-1",
        "limits.openfiles=65536",
        "limits.openfiles=abc",
        "limits.zombies=-1",
        "limits.zombies=100.1",
        "limits.zombies=NaN",
        "limits.zombies=1e2",
        "limits.zombies=.5",
        "limits.zombies=5.",
        "limits.zombies=0.1234567",
        "limits.transittunnels=0",
        "limits.transittunnels=1",
        "limits.transittunnels=25001",
        "notransit=yes",
        "reseed.file=http://example.org/i2pseeds.su3",
        "reseed.file=ftp://example.org/i2pseeds.su3",
        "reseed.file=https://",
        "reseed.file=https://example.org/a b.su3",
        "reseed.zipfile=https://example.org/a.zip",
        "reseed.zipfile=file:///tmp/a.zip",
        "reseed.zipfile=http://example.org/a.zip",
        "reseed.proxy=ftp://127.0.0.1:21",
        "reseed.proxy=http://",
        "reseed.proxy=http://127.0.0.1/path",
        "reseed.proxy=http://127.0.0.1:8080?x=1",
        "reseed.proxy=socks://user:pass@127.0.0.1:1080",
        "reseed.proxy=not-a-url",
        "reseed.threshold=65536",
        "reseed.threshold=-1",
        "reseed.threshold=abc",
        "reseed.followredirect=yes",
        "reseed.urls=http://example.org/i2pseeds.su3",
        "reseed.urls=https://a.example/x,http://b.example/y",
        "reseed.urls=https://a.example/x,https://a.example/x",
        "reseed.urls=https://a.example/x,,https://b.example/y",
        "reseed.urls=https://",
        "reseed.yggurls=http://127.0.0.1:7070/",
        "reseed.yggurls=http://[2001:db8::1]:7070/",
        "reseed.yggurls=https://[324::1]/",
        "reseed.yggurls=http://[324::1]/path",
        "reseed.yggurls=http://[324::1]/?x=1",
        "reseed.yggurls=http://[324::1]/,",
        "reseed.yggurls=http://[324::1],http://[324::1]",
        "reseed.yggurls=not-a-url",
        "meshnets.yggaddress=127.0.0.1",
        "meshnets.yggaddress=2001:db8::1",
        "meshnets.yggaddress=not-an-ip",
        "precomputation.elgamal=yes",
        "meshnets.yggdrasil=yes",
        "ssu2.proxy=ftp://127.0.0.1:21",
        "ssu2.proxy=socks://user:pass@127.0.0.1:1080",
        "ssu2.proxy=http://127.0.0.1/path",
        "ssu2.proxy=http://127.0.0.1:1080",
        "ssu2.proxy=socks5://127.0.0.1:1080/path",
        "log=console",
        "log=FILE",
        "log=file",
        "log=stdout\nlogfile=/tmp/ghosts-i2p.log",
        "log=syslog\nlogfile=/tmp/ghosts-i2p.log",
        "logclftime=yes",
        "upnp.enabled=yes",
        "upnp.name=",
        "addressbook.enabled=yes",
        "addressbook.defaulturl=http://example.com/hosts.txt",
        "addressbook.defaulturl=https://reg.i2p/hosts.txt",
        "addressbook.defaulturl=http://user@reg.i2p/hosts.txt",
        "addressbook.defaulturl=http://reg.i2p/hosts.txt?x=1",
        "addressbook.defaulturl=http://reg.i2p/hosts.txt#frag",
        "addressbook.defaulturl=http://reg.i2p",
        "addressbook.defaulturl=http://reg.i2p/bad path",
        "addressbook.defaulturl=reg.i2p",
        "addressbook.subscriptions=http://reg.i2p/hosts.txt,",
        "addressbook.subscriptions=http://reg.i2p/hosts.txt,http://reg.i2p/hosts.txt",
        "addressbook.subscriptions=http://example.com/hosts.txt",
        "addressbook.subscriptions=http://reg.i2p/hosts.txt,http://bad.example/hosts.txt",
        "sam.enabled=yes",
        "sam.address=not-an-ip",
        "sam.port=65536",
        "sam.portudp=-1",
        "i2cp.enabled=yes",
        "i2cp.address=::gg",
        "i2cp.port=65536",
        "i2cp.inboundlimit=-1",
        "i2cp.inboundlimit=abc",
        "i2cp.outboundlimit=4294967296",
        "sam.singlethread=yes",
        "i2cp.singlethread=no",
        "i2pcontrol.enabled=yes",
        "i2pcontrol.address=not-an-ip",
        "i2pcontrol.port=65536",
        "i2pcontrol.password=",
        "i2pcontrol.cert=",
        "i2pcontrol.key=",
        "httpproxy.enabled=yes",
        "httpproxy.address=not-an-ip",
        "httpproxy.port=65536",
        "httpproxy.inbound.length=3\nhttpproxy.inbound.lengthVariance=3",
        "httpproxy.inbound.quantity=17",
        "httpproxy.outbound.lengthVariance=-4",
        "httpproxy.latency.min=601000",
        "httpproxy.latency.min=100\nhttpproxy.latency.max=50",
        "httpproxy.i2p.streaming.maxOutboundSpeed=0",
        "httpproxy.i2p.streaming.maxInboundSpeed=1730000001",
        "httpproxy.i2p.streaming.profile=3",
        "httpproxy.i2p.streaming.maxWindowSize=0",
        "httpproxy.i2p.streaming.maxWindowSize=513",
        "httpproxy.i2cp.closeIdleTime=86400001",
        "httpproxy.i2cp.newDestOnResume=true",
        "httpproxy.i2cp.newDestOnResume=yes",
        "socksproxy.inbound.length=9",
        "socksproxy.outbound.quantity=0",
        "socksproxy.latency.min=200\nsocksproxy.latency.max=100",
        "socksproxy.i2p.streaming.profile=0",
        "socksproxy.i2p.streaming.maxWindowSize=600",
        "socksproxy.i2cp.closeIdleTime=abc",
        "socksproxy.i2cp.newDestOnResume=true",
        "socksproxy.i2cp.newDestOnResume=1",
        "shareddest.outbound.length=9",
        "shareddest.outbound.quantity=17",
        "shareddest.i2p.streaming.profile=9",
        "socksproxy.enabled=yes",
        "socksproxy.address=::gg",
        "socksproxy.port=-1",
        "socksproxy.outproxy.enabled=yes",
        "socksproxy.outproxy=",
        "socksproxy.outproxy=bad host",
        "socksproxy.outproxy=.example.com",
        "socksproxy.outproxy=example.com.",
        "socksproxy.outproxy=bad/host",
        "socksproxy.outproxyport=0",
        "socksproxy.outproxyport=65536",
        "socksproxy.outproxyport=-1",
        "http.enabled=yes",
        "http.auth=yes",
        "http.auth=true",
        "http.address=not-an-ip",
        "http.port=65536",
        "http.user=",
        "http.hostname=bad host",
        "http.hostname=bad/host",
        "http.webroot=relative",
        "http.webroot=/bad path",
        "http.webroot=/../private",
        "http.strictheaders=yes",
        "http.theme=neon",
        "http.showTotalTCSR=yes",
        "ntcp2.enabled=yes",
        "ntcp2.published=yes",
        "ntcp2.port=65536",
        "ntcp2.addressv6=127.0.0.1",
        "ntcp2.addressv6=gg::1",
        "ntcp2.version=1",
        "ntcp2.version=6",
        "ntcp2.proxy=ftp://127.0.0.1:21",
        "ntcp2.proxy=socks://user:pass@127.0.0.1:1080",
        "ntcp2.proxy=http://127.0.0.1/path",
        "ssu2.enabled=yes",
        "ssu2.published=yes",
        "ssu2.port=-1",
        "ssu2.mtu4=1279",
        "ssu2.mtu4=1501",
        "ssu2.mtu6=0x500",
        "ssu2.firewalled4=yes",
        "ssu2.firewalled6=1",
        "ssu2.proxy=not-a-url",
    ] {
        assert_eq!(load(text, &[]).unwrap_err(), ConfigError::InvalidValue);
    }
    assert_eq!(
        load("reseed.verify=false", &[]).unwrap_err(),
        ConfigError::UnsafeSetting
    );
    let family = load("family=My.Family-1\ntrust.family=FamilyA, family-b", &[]).unwrap();
    assert_eq!(family.family, "my.family-1");
    assert_eq!(family.trust_family, "familya,family-b");
    let cli_family = load(
        "",
        &["--family", "CliFamily", "--trust.family=FamilyA,family-b"],
    )
    .unwrap();
    assert_eq!(cli_family.family, "clifamily");
    assert_eq!(cli_family.trust_family, "familya,family-b");
    assert!(load("", &[]).unwrap().reload_requires_restart(&family));
    assert!(load("trust.enabled=true\ntrust.family=FamilyA", &[]).is_ok());
    assert_eq!(
        load("trust.enabled=true", &[]).unwrap_err(),
        ConfigError::InvalidValue
    );
    assert_eq!(
        load("family=bad name", &[]).unwrap_err(),
        ConfigError::InvalidValue
    );
    assert_eq!(
        load("trust.family=a,a", &[]).unwrap_err(),
        ConfigError::InvalidValue
    );
    assert_eq!(
        load("trust.family=a,", &[]).unwrap_err(),
        ConfigError::InvalidValue
    );
    assert_eq!(
        load("httpproxy.inbound.length=0", &[]).unwrap_err(),
        ConfigError::UnsafeSetting
    );
    let floodfill = load("floodfill=false", &[]).unwrap();
    assert!(!floodfill.floodfill);
    assert!(load("", &[]).unwrap().reload_requires_restart(&floodfill));
    let public_host = load("host=8.8.8.8:51777", &[]).unwrap();
    assert_eq!(
        public_host.host,
        Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8)))
    );
    assert_eq!(public_host.host_port, Some(51_777));
    assert!(load("", &[]).unwrap().reload_requires_restart(&public_host));
    assert_eq!(
        load("host=8.8.8.8:0", &[]).unwrap_err(),
        ConfigError::InvalidValue
    );
    assert_eq!(
        load("host=not-an-ip", &[]).unwrap_err(),
        ConfigError::InvalidValue
    );
    let precomputation = load("precomputation.elgamal=true", &[]).unwrap();
    assert!(precomputation.precomputation_elgamal);
    assert!(
        load("", &[])
            .unwrap()
            .reload_requires_restart(&precomputation)
    );
    let mesh_enabled = load("meshnets.yggdrasil=true", &[]).unwrap();
    assert!(mesh_enabled.meshnets_yggdrasil);
    assert!(
        load("", &[])
            .unwrap()
            .reload_requires_restart(&mesh_enabled)
    );
    let ssu2_proxy = load("ssu2.proxy=socks5://127.0.0.9:1080", &[]).unwrap();
    assert_eq!(
        ssu2_proxy.ssu2_proxy.as_deref(),
        Some("socks5://127.0.0.9:1080")
    );
    assert!(load("", &[]).unwrap().reload_requires_restart(&ssu2_proxy));
    let socks_scheme = load("ssu2.proxy=socks://127.0.0.9:1080", &[]).unwrap();
    assert_eq!(
        socks_scheme.ssu2_proxy.as_deref(),
        Some("socks://127.0.0.9:1080")
    );
    assert!(
        load("trust.family=FamilyA", &[])
            .unwrap()
            .reload_requires_restart(&load("trust.family=FamilyB", &[]).unwrap())
    );
    assert_eq!(
        load("shareddest.i2cp.leaseSetType=1", &[]).unwrap_err(),
        ConfigError::UnsupportedOption
    );
    assert_eq!(
        load("shareddest.i2cp.leaseSetType=5", &[])
            .unwrap()
            .shareddest_lease_set_type,
        5
    );
    assert_eq!(
        load("shareddest.i2cp.leaseSetEncType=6", &[])
            .unwrap()
            .shareddest_lease_set_enc_type,
        "6"
    );
    assert_eq!(
        load("shareddest.i2cp.leaseSetEncType=5,6,7,4,0", &[])
            .unwrap()
            .shareddest_lease_set_enc_type,
        "5,6,7,4,0"
    );
    assert_eq!(
        load("shareddest.i2cp.leaseSetEncType=8", &[]).unwrap_err(),
        ConfigError::UnsupportedOption
    );
    assert_eq!(load("ntcp2.version=3", &[]).unwrap().ntcp2_version, 3);
    assert_eq!(load("ntcp2.version=4", &[]).unwrap().ntcp2_version, 4);
    assert_eq!(load("ntcp2.version=5", &[]).unwrap().ntcp2_version, 5);
    assert_eq!(load("ssu2.version=3", &[]).unwrap().ssu2_version, 3);
    assert_eq!(load("ssu2.version=4", &[]).unwrap().ssu2_version, 4);
    assert_eq!(
        load("ssu2.version=5", &[]).unwrap_err(),
        ConfigError::InvalidValue
    );
    assert_eq!(
        load("sam.singlethread=false", &[]).unwrap_err(),
        ConfigError::UnsupportedOption
    );
    assert_eq!(
        load("i2cp.singlethread=false", &[]).unwrap_err(),
        ConfigError::UnsupportedOption
    );
    let ntp_defaults = load("nettime.enabled=true", &[]).unwrap();
    assert!(ntp_defaults.ntp_enabled);
    assert_eq!(ntp_defaults.ntp_servers, DEFAULT_NTP_SERVERS);
    assert_eq!(
        load(
            "nettime.enabled=true\nnettime.ntpservers=a.example,b.example",
            &[]
        )
        .unwrap_err(),
        ConfigError::InvalidValue
    );
    assert!(load("nettime.frompeers=true", &[]).unwrap().ntp_from_peers);
    assert!(!load("nettime.frompeers=false", &[]).unwrap().ntp_from_peers);
    assert!(load("[nettime]\nenabled=false\nfrompeers=false\nntpservers=ntp.example,127.0.0.1,[::1]\n[reseed]\nverify=true", &[]).is_ok());
    let sync = load(
        "nettime.enabled=true\nnettime.ntpservers=127.0.0.2:123,127.0.0.3:123,127.0.0.4:123",
        &[],
    )
    .unwrap();
    assert!(sync.ntp_enabled);
    assert_eq!(sync.ntp_servers.len(), 3);
    let reseed = load(
        "certsdir=/var/lib/ghosts-i2p/certs\nreseed.file=https://reseed.example/i2pseeds.su3",
        &[],
    )
    .unwrap();
    assert_eq!(
        reseed.certs_dir,
        Some(std::path::PathBuf::from("/var/lib/ghosts-i2p/certs"))
    );
    assert_eq!(
        reseed.reseed_file.as_deref(),
        Some("https://reseed.example/i2pseeds.su3")
    );
    assert!(load("", &[]).unwrap().reload_requires_restart(&reseed));
    let local = load("certsdir=\nreseed.file=/tmp/local.su3", &[]).unwrap();
    assert!(local.certs_dir.is_none());
    assert_eq!(local.reseed_file.as_deref(), Some("/tmp/local.su3"));
    assert!(!load("reseed.file=", &[]).unwrap().reseed_file.is_some());
    let urls = load(
        "reseed.followredirect=true\nreseed.threshold=17\nreseed.urls=https://a.example/x.su3,https://b.example/y.su3",
        &[],
    )
    .unwrap();
    assert!(urls.reseed_follow_redirects);
    assert_eq!(urls.reseed_threshold, 17);
    assert_eq!(
        urls.reseed_urls,
        vec![
            "https://a.example/x.su3".to_owned(),
            "https://b.example/y.su3".to_owned()
        ]
    );
    assert!(load("", &[]).unwrap().reload_requires_restart(&urls));
    assert_eq!(load("reseed.threshold=0", &[]).unwrap().reseed_threshold, 0);
    assert_eq!(
        load("reseed.threshold=65535", &[])
            .unwrap()
            .reseed_threshold,
        65535
    );
    let zip = load("reseed.zipfile=/tmp/seeds.zip", &[]).unwrap();
    assert_eq!(
        zip.reseed_zipfile,
        Some(std::path::PathBuf::from("/tmp/seeds.zip"))
    );
    assert!(load("", &[]).unwrap().reload_requires_restart(&zip));
    let proxy = load("reseed.proxy=http://127.0.0.7:3128", &[]).unwrap();
    assert_eq!(proxy.reseed_proxy.as_deref(), Some("http://127.0.0.7:3128"));
    assert!(load("", &[]).unwrap().reload_requires_restart(&proxy));
    let socks_proxy = load("reseed.proxy=socks5://127.0.0.8", &[]).unwrap();
    assert_eq!(
        socks_proxy.reseed_proxy.as_deref(),
        Some("socks5://127.0.0.8")
    );
    assert!(load("reseed.proxy=", &[]).unwrap().reseed_proxy.is_none());
    assert!(
        load("reseed.zipfile=", &[])
            .unwrap()
            .reseed_zipfile
            .is_none()
    );
    let cleared = load("reseed.urls=\nreseed.followredirect=false", &[]).unwrap();
    assert!(cleared.reseed_urls.is_empty());
    assert!(!cleared.reseed_follow_redirects);
    let logging = load(
        "logfile=/tmp/ghosts-i2p.log\nlogclftime=true\npidfile=/tmp/ghosts-i2p.pid",
        &[],
    )
    .unwrap();
    assert_eq!(
        logging.log_file,
        Some(std::path::PathBuf::from("/tmp/ghosts-i2p.log"))
    );
    assert_eq!(
        logging.pid_file,
        Some(std::path::PathBuf::from("/tmp/ghosts-i2p.pid"))
    );
    assert!(logging.log_clftime);
    assert!(load("", &[]).unwrap().reload_requires_restart(&logging));
    let stdout_log = load("log=stdout", &[]).unwrap();
    assert_eq!(stdout_log.log_destination, LogDestination::Stdout);
    assert!(load("", &[]).unwrap().reload_requires_restart(&stdout_log));
    let file_log = load("log=file\nlogfile=/tmp/ghosts-i2p.log", &[]).unwrap();
    assert_eq!(file_log.log_destination, LogDestination::File);
    let syslog_log = load("log=syslog", &[]).unwrap();
    assert_eq!(syslog_log.log_destination, LogDestination::Syslog);
    assert_eq!(
        load("log=", &[]).unwrap().log_destination,
        LogDestination::Default
    );
    let no_logfile = load("logfile=\npidfile=", &[]).unwrap();
    assert!(no_logfile.log_file.is_none());
    assert!(no_logfile.pid_file.is_none());
    assert!(!no_logfile.log_clftime);
    assert_eq!(
        load(
            "upnp.name=01234567890123456789012345678901234567890123456789012345678901234",
            &[]
        )
        .unwrap_err(),
        ConfigError::InvalidValue
    );
    let upnp = load("upnp.enabled=true\nupnp.name=Ghosts-I2P Router", &[]).unwrap();
    assert!(upnp.upnp_enabled);
    assert_eq!(upnp.upnp_name, "Ghosts-I2P Router");
    assert!(load("", &[]).unwrap().reload_requires_restart(&upnp));
    let ab = load(
        "addressbook.enabled=false\naddressbook.hostsfile=/tmp/ghosts-i2p-hosts.txt",
        &[],
    )
    .unwrap();
    assert!(!ab.addressbook_enabled);
    assert_eq!(
        ab.addressbook_hostsfile,
        Some(std::path::PathBuf::from("/tmp/ghosts-i2p-hosts.txt"))
    );
    assert!(load("", &[]).unwrap().reload_requires_restart(&ab));
    let subscriptions = load(
        "addressbook.defaulturl=http://shx5vqsw7usdaunyzr2qmes2fq37oumybpudrd4jjj4e4vk4uusa.b32.i2p/hosts.txt\naddressbook.subscriptions=http://reg.i2p/hosts.txt,http://other.i2p/sub/hosts.txt",
        &[],
    )
    .unwrap();
    assert_eq!(
        subscriptions.addressbook_default_url.as_deref(),
        Some("http://shx5vqsw7usdaunyzr2qmes2fq37oumybpudrd4jjj4e4vk4uusa.b32.i2p/hosts.txt")
    );
    assert_eq!(
        subscriptions.addressbook_subscriptions,
        vec![
            "http://reg.i2p/hosts.txt".to_owned(),
            "http://other.i2p/sub/hosts.txt".to_owned()
        ]
    );
    assert!(
        load("", &[])
            .unwrap()
            .reload_requires_restart(&subscriptions)
    );
    let cleared_subscriptions =
        load("addressbook.defaulturl=\naddressbook.subscriptions=", &[]).unwrap();
    assert!(cleared_subscriptions.addressbook_default_url.is_none());
    assert!(cleared_subscriptions.addressbook_subscriptions.is_empty());
    let empty_ab = load("addressbook.hostsfile=", &[]).unwrap();
    assert!(empty_ab.addressbook_hostsfile.is_none());
    assert!(empty_ab.addressbook_enabled);
    let services = load(
        "sam.enabled=false\nsam.address=127.0.0.2\nsam.port=7657\nsam.portudp=7658\ni2cp.enabled=true\ni2cp.address=127.0.0.3\ni2cp.port=7655",
        &[],
    )
    .unwrap();
    assert!(!services.sam_enabled);
    assert_eq!(services.sam_address.to_string(), "127.0.0.2");
    assert_eq!((services.sam_port, services.sam_udp_port), (7657, 7658));
    assert!(services.i2cp_enabled);
    assert_eq!(services.i2cp_address.to_string(), "127.0.0.3");
    assert_eq!(services.i2cp_port, 7655);
    assert!(load("", &[]).unwrap().reload_requires_restart(&services));
    let control = load(
        "i2pcontrol.enabled=true\ni2pcontrol.address=127.0.0.4\ni2pcontrol.port=7651\ni2pcontrol.password=control-password\ni2pcontrol.cert=/tmp/a.crt\ni2pcontrol.key=/tmp/a.key",
        &[],
    )
    .unwrap();
    assert!(control.i2pcontrol_enabled);
    assert_eq!(control.i2pcontrol_address.to_string(), "127.0.0.4");
    assert_eq!(control.i2pcontrol_port, 7651);
    assert_eq!(control.i2pcontrol_password, "control-password");
    assert_eq!(
        control.i2pcontrol_cert,
        std::path::PathBuf::from("/tmp/a.crt")
    );
    assert_eq!(
        control.i2pcontrol_key,
        std::path::PathBuf::from("/tmp/a.key")
    );
    assert!(load("", &[]).unwrap().reload_requires_restart(&control));
    assert!(
        load("", &["--i2pcontrol.enabled"])
            .unwrap()
            .i2pcontrol_enabled
    );
    let proxies = load(
        "httpproxy.enabled=true\nhttpproxy.address=127.0.0.5\nhttpproxy.port=4445\nsocksproxy.enabled=true\nsocksproxy.address=127.0.0.6\nsocksproxy.port=4448",
        &[],
    )
    .unwrap();
    assert!(proxies.httpproxy_enabled && proxies.socksproxy_enabled);
    assert_eq!(proxies.httpproxy_address.to_string(), "127.0.0.5");
    assert_eq!(proxies.httpproxy_port, 4445);
    assert_eq!(proxies.socksproxy_address.to_string(), "127.0.0.6");
    assert_eq!(proxies.socksproxy_port, 4448);
    assert!(load("", &[]).unwrap().reload_requires_restart(&proxies));
    assert!(
        load("", &["--httpproxy.enabled"])
            .unwrap()
            .httpproxy_enabled
    );
    assert!(
        load("", &["--socksproxy.enabled"])
            .unwrap()
            .socksproxy_enabled
    );
    let console = load(
        "http.enabled=true\nhttp.address=127.0.0.7\nhttp.port=7071\nhttp.auth=true\nhttp.user=viewer\nhttp.pass=console-password\nhttp.strictheaders=true\nhttp.hostname=console.local\nhttp.webroot=/console",
        &[],
    )
    .unwrap();
    assert!(console.http_enabled && console.http_auth && console.http_strict_headers);
    assert_eq!(console.http_address.to_string(), "127.0.0.7");
    assert_eq!(console.http_port, 7071);
    assert_eq!(console.http_user, "viewer");
    assert_eq!(console.http_pass, "console-password");
    assert_eq!(console.http_hostname, "console.local");
    assert_eq!(console.http_webroot, "/console");
    assert!(load("", &[]).unwrap().reload_requires_restart(&console));
    assert!(load("", &["--http.enabled"]).unwrap().http_enabled);
    assert!(!format!("{console:?}").contains("console-password"));
    assert_eq!(
        load("http.lang=unknown", &[]).unwrap_err(),
        ConfigError::UnsupportedOption
    );
    let themed = load(
        "http.lang=french\nhttp.showTotalTCSR=true\nhttp.theme=dark",
        &[],
    )
    .unwrap();
    assert_eq!(themed.http_lang, "french");
    assert!(themed.http_show_total_tcsr);
    assert_eq!(themed.http_theme, "dark");
    assert!(load("", &[]).unwrap().reload_requires_restart(&themed));
    assert_eq!(
        load("httpproxy.signaturetype=6", &[]).unwrap_err(),
        ConfigError::UnsupportedOption
    );
    assert_eq!(
        load("socksproxy.signaturetype=4", &[]).unwrap_err(),
        ConfigError::UnsupportedOption
    );
    assert_eq!(
        load("socksproxy.i2cp.leaseSetType=5", &[])
            .unwrap()
            .socksproxy_lease_set_type,
        5
    );
    assert_eq!(
        load("socksproxy.i2cp.leaseSetEncType=6,4,0", &[])
            .unwrap()
            .socksproxy_lease_set_enc_type,
        "6,4,0"
    );
    assert_eq!(
        load("socksproxy.i2cp.leaseSetPrivKey=opaque", &[]).unwrap_err(),
        ConfigError::InvalidValue
    );
    let psk = load(
        "socksproxy.i2cp.leaseSetPrivKey=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
        &[],
    )
    .unwrap();
    assert_eq!(
        psk.socksproxy_destination.lease_set_priv_key,
        Some([1u8; 32])
    );
    let outproxy = load("httpproxy.outproxy=http://outproxy.i2p:4444", &[]).unwrap();
    assert_eq!(
        outproxy.httpproxy_outproxy.as_deref(),
        Some("http://outproxy.i2p:4444")
    );
    assert!(load("", &[]).unwrap().reload_requires_restart(&outproxy));
    assert_eq!(
        load("httpproxy.outproxy=https://outproxy.i2p", &[]).unwrap_err(),
        ConfigError::InvalidValue
    );
    assert_eq!(
        load("httpproxy.outproxy=http://example.com:80", &[]).unwrap_err(),
        ConfigError::InvalidValue
    );
    let keys = load(
        "httpproxy.keys=proxy.keys\nsocksproxy.keys=transient-socks",
        &[],
    )
    .unwrap();
    assert_eq!(keys.httpproxy_keys, "proxy.keys");
    assert_eq!(keys.socksproxy_keys, "transient-socks");
    assert!(load("", &[]).unwrap().reload_requires_restart(&keys));
    let proxy_destinations = load(
        "httpproxy.inbound.length=3\nhttpproxy.outbound.length=4\nhttpproxy.inbound.quantity=6\nhttpproxy.outbound.quantity=7\nhttpproxy.inbound.lengthVariance=1\nhttpproxy.outbound.lengthVariance=-1\nhttpproxy.latency.min=10\nhttpproxy.latency.max=500\nhttpproxy.i2p.streaming.maxOutboundSpeed=1000000\nhttpproxy.i2p.streaming.maxInboundSpeed=2000000\nhttpproxy.i2p.streaming.profile=2\nhttpproxy.i2p.streaming.maxWindowSize=256\nhttpproxy.i2cp.closeIdleTime=5000\nhttpproxy.i2cp.newDestOnResume=true\nsocksproxy.inbound.length=2\nsocksproxy.outbound.length=5\nsocksproxy.inbound.quantity=4\nsocksproxy.outbound.quantity=5\nsocksproxy.latency.min=0\nsocksproxy.latency.max=1000\nsocksproxy.i2p.streaming.maxOutboundSpeed=3000000\nsocksproxy.i2p.streaming.maxInboundSpeed=4000000\nsocksproxy.i2p.streaming.profile=1\nsocksproxy.i2p.streaming.maxWindowSize=128\nsocksproxy.i2cp.closeIdleTime=99\nsocksproxy.i2cp.newDestOnResume=false\nshareddest.inbound.length=2\nshareddest.outbound.length=3\nshareddest.inbound.quantity=4\nshareddest.outbound.quantity=5\nshareddest.i2cp.leaseSetType=3\nshareddest.i2cp.leaseSetEncType=4\nshareddest.i2p.streaming.profile=2",
        &[],
    )
    .unwrap();
    assert_eq!(
        (
            proxy_destinations.httpproxy_destination.inbound.length,
            proxy_destinations.httpproxy_destination.outbound.length,
            proxy_destinations.httpproxy_destination.inbound.quantity,
            proxy_destinations.httpproxy_destination.outbound.quantity,
            proxy_destinations.httpproxy_destination.profile,
            proxy_destinations.httpproxy_destination.max_window
        ),
        (3, 4, 6, 7, 2, 256)
    );
    assert_eq!(
        (
            proxy_destinations.httpproxy_close_idle_ms,
            proxy_destinations.httpproxy_new_dest_on_resume
        ),
        (5000, true)
    );
    assert_eq!(
        (
            proxy_destinations.socksproxy_destination.inbound.length,
            proxy_destinations.socksproxy_destination.outbound.length,
            proxy_destinations.socksproxy_destination.inbound.quantity,
            proxy_destinations.socksproxy_destination.outbound.quantity,
            proxy_destinations.socksproxy_destination.max_window
        ),
        (2, 5, 4, 5, 128)
    );
    assert_eq!(
        (
            proxy_destinations.shareddest_destination.inbound.quantity,
            proxy_destinations.shareddest_destination.outbound.quantity,
            proxy_destinations.shareddest_lease_set_type,
            proxy_destinations.shareddest_lease_set_enc_type.as_str()
        ),
        (4, 5, 3, "4")
    );
    assert!(
        load("", &[])
            .unwrap()
            .reload_requires_restart(&proxy_destinations)
    );
    let cli_resume = load(
        "httpproxy.i2cp.closeIdleTime=100",
        &["--httpproxy.i2cp.newDestOnResume"],
    )
    .unwrap();
    assert!(cli_resume.httpproxy_new_dest_on_resume);
    assert!(load("shareddest.i2p.streaming.profile=1", &[]).is_ok());
    assert!(load("shareddest.outbound.quantity=16", &[]).is_ok());
    let proxy_features = load(
        "httpproxy.addresshelper=false\nhttpproxy.senduseragent=true",
        &[],
    )
    .unwrap();
    assert!(!proxy_features.httpproxy_addresshelper);
    assert!(proxy_features.httpproxy_senduseragent);
    assert!(
        load("", &[])
            .unwrap()
            .reload_requires_restart(&proxy_features)
    );
    assert_eq!(
        load("httpproxy.addresshelper=yes", &[]).unwrap_err(),
        ConfigError::InvalidValue
    );
    assert_eq!(
        load("httpproxy.senduseragent=1", &[]).unwrap_err(),
        ConfigError::InvalidValue
    );
    let proxy_crypto = load(
        "httpproxy.signaturetype=7\nhttpproxy.i2cp.leaseSetType=3\nhttpproxy.i2cp.leaseSetEncType=4\nsocksproxy.i2cp.leaseSetEncType=4,0",
        &[],
    )
    .unwrap();
    assert_eq!(proxy_crypto.httpproxy_lease_set_enc_type, "4");
    assert_eq!(proxy_crypto.socksproxy_lease_set_enc_type, "4,0");
    assert!(
        load("", &[])
            .unwrap()
            .reload_requires_restart(&proxy_crypto)
    );
    let transport = load(
        "ntcp2.enabled=false\nntcp2.published=false\nntcp2.port=14567\nntcp2.addressv6=2001:db8::1\nntcp2.version=2\nssu2.enabled=true\nssu2.published=false\nssu2.port=14568\nssu2.mtu4=1400\nssu2.mtu6=1420\nssu2.firewalled4=true\nssu2.firewalled6=true\nssu2.version=2",
        &[],
    )
    .unwrap();
    assert!(!transport.ntcp2_enabled && !transport.ntcp2_published);
    assert_eq!(transport.ntcp2_port, 14567);
    assert_eq!(transport.ntcp2_addressv6.to_string(), "2001:db8::1");
    assert_eq!(transport.ntcp2_version, 2);
    let proxied = load("ntcp2.proxy=socks5://127.0.0.9:1080", &[]).unwrap();
    assert_eq!(
        proxied.ntcp2_proxy.as_deref(),
        Some("socks5://127.0.0.9:1080")
    );
    assert!(load("", &[]).unwrap().reload_requires_restart(&proxied));
    assert!(load("ntcp2.proxy=", &[]).unwrap().ntcp2_proxy.is_none());
    assert!(transport.ssu2_enabled && !transport.ssu2_published);
    assert_eq!(transport.ssu2_port, 14568);
    assert_eq!((transport.ssu2_mtu4, transport.ssu2_mtu6), (1400, 1420));
    assert!(transport.ssu2_firewalled4 && transport.ssu2_firewalled6);
    assert_eq!(transport.ssu2_version, 2);
    assert!(load("", &[]).unwrap().reload_requires_restart(&transport));
    assert_eq!(
        load("ssu2.mtu4=1280\nssu2.mtu6=1500", &[])
            .unwrap()
            .ssu2_mtu4,
        1280
    );
    assert!(load("", &["--ssu2.enabled"]).unwrap().ssu2_enabled);
    let i2cp_limits = load(
        "sam.singlethread=true\ni2cp.singlethread=true\ni2cp.inboundlimit=128\ni2cp.outboundlimit=256",
        &[],
    )
    .unwrap();
    assert!(i2cp_limits.sam_singlethread && i2cp_limits.i2cp_singlethread);
    assert_eq!(
        (
            i2cp_limits.i2cp_inbound_limit,
            i2cp_limits.i2cp_outbound_limit
        ),
        (128, 256)
    );
    assert!(load("", &[]).unwrap().reload_requires_restart(&i2cp_limits));
    assert_eq!(
        load("i2cp.inboundlimit=4294967295", &[])
            .unwrap()
            .i2cp_inbound_limit,
        u32::MAX
    );
}

#[test]
fn bandwidth_values_and_reload_classification_are_typed() {
    for (value, expected) in [
        ("L", Bandwidth::Limited(32)),
        ("O", Bandwidth::Limited(256)),
        ("P", Bandwidth::Limited(2048)),
        ("X", Bandwidth::Unlimited),
        ("4096", Bandwidth::Limited(4096)),
    ] {
        assert_eq!(
            load(&format!("bandwidth={value}"), &[]).unwrap().bandwidth,
            expected
        );
    }
    let old = load("", &[]).unwrap();
    let reload = load(
        "loglevel=debug\nshare=50\npersist.profiles=false\npersist.addressbook=false\npersist.netdbinterval=15",
        &[],
    )
    .unwrap();
    assert!(!old.reload_requires_restart(&reload));
    let process_limits = load(
        "limits.coresize=1024\nlimits.openfiles=4096\nlimits.zombies=12.5",
        &[],
    )
    .unwrap();
    assert_eq!(process_limits.limits_zombies_micros, 12_500_000);
    assert_eq!(
        (
            process_limits.limits_coresize,
            process_limits.limits_openfiles
        ),
        (1024, 4096)
    );
    assert!(
        load("", &[])
            .unwrap()
            .reload_requires_restart(&process_limits)
    );
    assert_eq!(
        load("limits.coresize=4294967295", &[])
            .unwrap()
            .limits_coresize,
        u32::MAX
    );
    let transit = load("notransit=true\nlimits.transittunnels=2", &[]).unwrap();
    assert!(transit.notransit);
    assert_eq!(transit.max_transit_tunnels, 2);
    assert!(!old.reload_requires_restart(&transit));
    assert_eq!(
        load("limits.transittunnels=25000", &[])
            .unwrap()
            .max_transit_tunnels,
        25_000
    );
    assert!(!reload.persist_profiles);
    assert!(!reload.persist_addressbook);
    assert_eq!(reload.persist_netdb_interval_seconds, 15);
    assert_eq!(
        load("persist.netdbinterval=1800", &[])
            .unwrap()
            .persist_netdb_interval_seconds,
        1800
    );
    assert!(
        !load("persist.profiles=false", &[])
            .unwrap()
            .persist_profiles
    );
    assert!(
        !load("persist.addressbook=false", &[])
            .unwrap()
            .persist_addressbook
    );
    let trusted = load(
        "trust.enabled=true\ntrust.routers=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
        &[],
    )
    .unwrap();
    assert!(trusted.trust_enabled);
    let hidden = load(
        "[trust]\nenabled=true\nhidden=true\nrouters=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
        &[],
    )
    .unwrap();
    assert!(hidden.trust_hidden);
    assert!(trusted.reload_requires_restart(&hidden));
    assert_eq!(
        trusted.trust_routers,
        vec![ghosts_i2p_core::wire::RouterHash::from_bytes([1; 32])]
    );
    assert!(old.reload_requires_restart(&trusted));
    let dormant = load(
        "trust.routers=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
        &[],
    )
    .unwrap();
    assert!(!dormant.trust_enabled);
    assert_eq!(dormant.trust_routers.len(), 1);
    let ntp = load(
        "nettime.enabled=true\nnettime.ntpsyncinterval=1\nnettime.ntpservers=127.0.0.2:123,127.0.0.3:123,127.0.0.4:123",
        &[],
    )
    .unwrap();
    assert!(!old.reload_requires_restart(&ntp));
    for text in [
        "port=1234",
        "datadir=separate",
        "netid=3",
        "ipv6=true",
        "nettime.frompeers=false",
        "exploratory.outbound.length=3",
        "exploratory.outbound.quantity=4",
        "exploratory.inbound.length=1",
        "exploratory.inbound.quantity=2",
        "ifname=eth0",
        "ifname4=eth0",
        "ifname6=eth1",
        "reseed.yggurls=http://[324::1]:7070/",
        "meshnets.yggaddress=324::1",
        "conf=/tmp/main.conf",
        "service=true",
        "insomnia=true",
        "close=exit",
        "unix.handle_sigtstp=true",
        "reservedrange=false",
        "openbsd.pledge_file=/tmp/pledge",
        "openbsd.unveil_enabled=false",
        "socksproxy.outproxy=proxy.example",
        "socksproxy.outproxyport=1080",
        "addressbook.defaulturl=http://other.i2p/hosts.txt",
        "addressbook.subscriptions=http://reg.i2p/hosts.txt,http://other.i2p/hosts.txt",
    ] {
        assert!(old.reload_requires_restart(&load(text, &[]).unwrap()));
    }
    let pools = load(
        "exploratory.outbound.length=4\nexploratory.outbound.quantity=5\nexploratory.inbound.length=3\nexploratory.inbound.quantity=2",
        &[],
    )
    .unwrap();
    assert_eq!(
        (
            pools.outbound_length,
            pools.outbound_quantity,
            pools.inbound_length,
            pools.inbound_quantity
        ),
        (4, 5, 3, 2)
    );
    assert!(load("exploratory.outbound.quantity=0", &[]).is_ok());
    assert!(load("exploratory.inbound.quantity=0", &[]).is_ok());
}

#[test]
fn duplicate_ambiguous_and_malformed_inputs_are_not_guessed() {
    for text in [
        "port=1\nport=2",
        "[x]\na=1\n[x]\nb=2",
        "nettime.enabled=false\n[nettime]\nenabled=false",
    ] {
        assert!(matches!(
            load(text, &[]),
            Err(ConfigError::Duplicate { .. })
        ));
    }
    for text in [
        "[x",
        "[x] trailing",
        "[../x]",
        "=secret",
        "missing assignment",
        "a=\0secret",
    ] {
        assert!(matches!(load(text, &[]), Err(ConfigError::Syntax { .. })));
    }
    for args in [
        vec!["--port=1", "--port=2"],
        vec!["port=1"],
        vec!["--port"],
        vec!["--por=1"],
        vec!["--port=-1"],
    ] {
        assert!(load("", &args).is_err());
    }
}

#[test]
fn document_and_snapshot_diagnostics_never_echo_values() {
    let secret = "UNIQUE-SECRET-MARKER";
    let document = Document::parse(
        &format!("[i2pcontrol]\npassword={secret}"),
        ParseLimits::default(),
    )
    .unwrap();
    assert!(!format!("{document:?}").contains(secret));
    let error = load(&format!("[i2pcontrol]\nport={secret}"), &[]).unwrap_err();
    assert!(!error.to_string().contains(secret));
    let config = load(&format!("datadir={secret}"), &[]).unwrap();
    assert!(!format!("{config:?}").contains(secret));
    let config = load(&format!("[i2pcontrol]\npassword={secret}"), &[]).unwrap();
    assert!(!format!("{config:?}").contains(secret));
    let error = load(&format!("[i2pcontrol]\npassword={secret}\nkey="), &[]).unwrap_err();
    assert!(!error.to_string().contains(secret));
    let long_password = format!("i2pcontrol.password={}", "x".repeat(257));
    assert_eq!(
        load(&long_password, &[]).unwrap_err(),
        ConfigError::InvalidValue
    );
    let error = load(&format!("port={secret}"), &[]).unwrap_err();
    assert!(!format!("{error:?}").contains(secret));
}

#[test]
fn parsing_limits_bound_text_sections_entries_values_and_cli_work() {
    let limits = ParseLimits {
        bytes: 10,
        entries: 1,
        sections: 1,
        value_bytes: 2,
    };
    for text in ["a=123", "a=1\nb=2", "[a]\n[b]", "a=12345678901"] {
        assert_eq!(
            Document::parse(text, limits).unwrap_err(),
            ConfigError::Limit
        );
    }
    assert!(Document::parse("a=12", limits).is_ok());
    assert_eq!(
        RouterConfig::load("", &["--port=123456"], limits).unwrap_err(),
        ConfigError::Limit
    );
}

#[test]
fn tunnel_sections_validate_required_fields_and_do_not_create_services() {
    let text = "[client]\ntype=client\nport=6668\ndestination=irc.example.i2p\n[server]\ntype=server\nport=8080\nhost=127.0.0.1\nkeys=PRIVATE-KEY-PATH";
    let specs = parse_tunnels(text, ParseLimits::default()).unwrap();
    assert_eq!(specs.len(), 2);
    assert!(!specs[0].server);
    assert_eq!(specs[0].keys, "transient");
    assert!(specs[1].server);
    assert_eq!(specs[1].port, 8080);
    assert!(!format!("{:?}", specs[1]).contains("PRIVATE-KEY-PATH"));
    for bad in [
        "a=1",
        "[x]\ntype=client\nport=1",
        "[x]\ntype=server\nport=1\nhost=x",
        "[x]\ntype=client\nport=0\ndestination=x",
        "[x]\ntype=client\nport=1\ndestination=x\nkeys=",
        "[x]\ntype=udpclient\nport=1\ndestination=x",
        "[x]\ntype=client\nport=1\ndestination=x\nssl=true",
    ] {
        assert!(parse_tunnels(bad, ParseLimits::default()).is_err());
    }
}

#[test]
fn stream_validation_bounds_reads_and_rejects_partial_input() {
    use std::io::{ErrorKind, Read};
    let limits = ParseLimits {
        bytes: 7,
        ..ParseLimits::default()
    };
    assert_eq!(
        RouterConfig::from_reader(&b"port=42"[..], limits)
            .unwrap()
            .port,
        42
    );
    let mut long = &b"port=420000"[..];
    assert_eq!(
        RouterConfig::from_reader(&mut long, limits).unwrap_err(),
        InputError::Config(ConfigError::Limit)
    );
    assert_eq!(long, b"000");
    assert_eq!(
        RouterConfig::from_reader(&[255][..], limits).unwrap_err(),
        InputError::Encoding
    );
    struct Failed;
    impl Read for Failed {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(ErrorKind::BrokenPipe.into())
        }
    }
    let partial = (&b"port=42"[..]).chain(Failed);
    assert_eq!(
        RouterConfig::from_reader(partial, limits).unwrap_err(),
        InputError::Read(ErrorKind::BrokenPipe)
    );
}

#[test]
fn bob_config_defaults_bounds_and_restart_classification() {
    let defaults = load("", &[]).unwrap();
    assert!(!defaults.bob_enabled);
    assert_eq!(
        defaults.bob_address,
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
    );
    assert_eq!(defaults.bob_port, 12827);
    let configured = load(
        "bob.enabled=true\nbob.address=127.0.0.2\nbob.port=2828",
        &[],
    )
    .unwrap();
    assert!(configured.bob_enabled);
    assert_eq!(
        configured.bob_address,
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 2))
    );
    assert_eq!(configured.bob_port, 2828);
    assert!(defaults.reload_requires_restart(&configured));
    assert!(load("bob.enabled=yes", &[]).is_err());
    assert!(load("bob.address=not-an-ip", &[]).is_err());
    assert!(load("bob.port=65536", &[]).is_err());
}
