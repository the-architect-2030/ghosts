use ghosts_core::config::*;

#[test]
fn destination_defaults_and_named_sections_have_typed_reference_values() {
    let client = DestinationOptions::parse("", ParseLimits::default(), false).unwrap();
    assert_eq!(
        (
            client.inbound.length,
            client.inbound.quantity,
            client.inbound.variance
        ),
        (3, 5, 0)
    );
    assert_eq!(
        (
            client.initial_ack_delay_ms,
            client.max_window,
            client.max_resends
        ),
        (200, 512, 10)
    );
    assert!(!client.answer_pings);
    assert!(DestinationOptions::defaults(true).answer_pings);
    let options = DestinationOptions::parse("[inbound]\nlength=4\nquantity=8\nlengthVariance=-2\n[i2p.streaming]\nprofile=2\nmaxWindowSize=64", ParseLimits::default(), false).unwrap();
    assert_eq!(
        options.inbound,
        TunnelDemand {
            length: 4,
            quantity: 8,
            variance: -2
        }
    );
    assert_eq!((options.profile, options.max_window), (2, 64));
}

#[test]
fn every_destination_parameter_is_classified_and_unported_controls_fail() {
    let mut unique = std::collections::BTreeSet::new();
    for key in DESTINATION_OPTIONS.lines() {
        assert!(unique.insert(key));
        let status = destination_option_status(key);
        assert_ne!(status, OptionStatus::Unknown);
        if status == OptionStatus::Deferred {
            assert_eq!(
                DestinationOptions::parse(&format!("{key}=SECRET"), ParseLimits::default(), false)
                    .unwrap_err(),
                ConfigError::UnsupportedOption
            );
        }
    }
    for key in ["i2cp.leaseSetClient.dh.123", "i2cp.leaseSetClient.psk.001"] {
        assert_eq!(destination_option_status(key), OptionStatus::Deferred);
        let error =
            DestinationOptions::parse(&format!("{key}=SECRET"), ParseLimits::default(), true)
                .unwrap_err();
        assert_eq!(error, ConfigError::UnsupportedOption);
        assert!(!error.to_string().contains("SECRET"));
    }
    for key in [
        "i2cp.leaseSetClient.dh.typo",
        "i2p.streaming.typo",
        "inbound.lenght",
    ] {
        assert_eq!(destination_option_status(key), OptionStatus::Unknown);
    }
}

#[test]
fn destination_bounds_and_security_downgrades_are_not_clamped_or_ignored() {
    for text in [
        "inbound.quantity=0",
        "outbound.quantity=17",
        "inbound.length=8",
        "inbound.lengthVariance=-128",
        "outbound.lengthVariance=3",
        "latency.min=200\nlatency.max=100",
        "latency.max=600001",
        "i2p.streaming.initialAckDelay=10001",
        "i2p.streaming.maxWindowSize=0",
        "i2p.streaming.maxWindowSize=513",
        "i2p.streaming.maxResends=11",
        "i2p.streaming.profile=3",
        "i2p.streaming.maxConcurrentStreams=2049",
        "i2p.streaming.maxOutboundSpeed=0",
        "i2p.streaming.maxConnsPerMinute=100001",
    ] {
        assert_eq!(
            DestinationOptions::parse(text, ParseLimits::default(), false).unwrap_err(),
            ConfigError::InvalidValue
        );
    }
    for text in ["inbound.length=0", "i2p.streaming.dontSign=true"] {
        assert_eq!(
            DestinationOptions::parse(text, ParseLimits::default(), false).unwrap_err(),
            ConfigError::UnsafeSetting
        );
    }
    for text in [
        "i2cp.leaseSetType=5",
        "i2cp.leaseSetEncType=6,4",
        "i2cp.leaseSetEncType=4,0",
        "i2cp.leaseSetAuthType=1",
    ] {
        assert_eq!(
            DestinationOptions::parse(text, ParseLimits::default(), false).unwrap_err(),
            ConfigError::UnsupportedOption
        );
    }
    assert!(DestinationOptions::parse("i2cp.leaseSetType=3\ni2cp.leaseSetEncType=4\ni2cp.leaseSetAuthType=0\ni2p.streaming.dontSign=false", ParseLimits::default(), false).is_ok());
}

#[test]
fn attributed_contrib_irc_schema_and_timing_settings_parse_without_activation() {
    // Source-derived example, PurpleI2P BSD-3-Clause; retained in THIRD_PARTY_LICENSES.md.
    let text = "[IRC-ILITA]\ntype=client\naddress=127.0.0.1\nport=6668\ndestination=irc.ilita.i2p\ndestinationport=6667\nkeys=irc-keys.dat\ni2p.streaming.profile=2\nconnecttimeout=30\nkeepaliveinterval=60\ni2cp.closeIdleTime=1000\ni2cp.newDestOnResume=true";
    let specs = parse_tunnels(text, ParseLimits::default()).unwrap();
    assert_eq!(
        (
            specs[0].port,
            specs[0].destination_port,
            specs[0].destination_options.profile
        ),
        (6668, 6667, 2)
    );
    assert_eq!(specs[0].connect_timeout_seconds, 30);
    assert!(specs[0].new_destination_on_resume);
    assert_eq!(
        specs[0].require_runtime_support(),
        Err(ConfigError::UnsupportedOption)
    );
    assert!(!format!("{:?}", specs[0]).contains("irc-keys.dat"));
}

#[test]
fn access_list_alias_is_visible_bounded_and_rejects_noncanonical_hashes() {
    let hash = format!("{}=", "A".repeat(43));
    let base = "[server]\ntype=server\nhost=127.0.0.1\nport=80\nkeys=server.keys\n";
    let specs = parse_tunnels(&format!("{base}whitelist={hash}"), ParseLimits::default()).unwrap();
    assert_eq!(specs[0].warnings, [ConfigWarning::DeprecatedWhitelist]);
    match &specs[0].access {
        AccessPolicy::AllowList(entries) => {
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].as_bytes(), &[0; 32]);
        }
        _ => panic!("ACL was silently discarded"),
    }
    for extra in [
        format!("accesslist={hash}\nwhitelist={hash}"),
        format!("accesslist={hash},{hash}"),
        "accesslist=AAAA".to_owned(),
        format!("accesslist={}B=", "A".repeat(42)),
    ] {
        assert!(parse_tunnels(&format!("{base}{extra}"), ParseLimits::default()).is_err());
    }
    let unrestricted =
        parse_tunnels(&format!("{base}accesslist="), ParseLimits::default()).unwrap();
    assert_eq!(unrestricted[0].access, AccessPolicy::Unrestricted);
}

#[test]
fn snapshots_reject_cross_file_name_listener_and_server_identity_collisions() {
    let a = "[a]\ntype=client\nport=1234\ndestination=a.i2p";
    let same_name = "[a]\ntype=client\nport=1235\ndestination=b.i2p";
    let same_listener = "[b]\ntype=client\nport=1234\ndestination=b.i2p";
    let wildcard_listener = "[b]\ntype=client\naddress=0.0.0.0\nport=1234\ndestination=b.i2p";
    for duplicate in [same_name, same_listener, wildcard_listener] {
        assert!(
            ConfigurationSnapshot::prepare("", &[a, duplicate], &[], ParseLimits::default())
                .is_err()
        );
    }
    let server = "[server]\ntype=server\nhost=127.0.0.1\nport=80\nkeys=server.keys\ninport=8888";
    let duplicate_server = server.replace("[server]", "[other]");
    assert!(
        ConfigurationSnapshot::prepare(
            "",
            &[server, &duplicate_server],
            &[],
            ParseLimits::default()
        )
        .is_err()
    );
}

#[test]
fn snapshot_preparation_is_atomic_and_enforces_aggregate_not_just_per_file_limits() {
    let previous =
        ConfigurationSnapshot::prepare("port=1234", &[], &[], ParseLimits::default()).unwrap();
    let saved = previous.clone();
    assert!(
        ConfigurationSnapshot::prepare("port=invalid", &[], &[], ParseLimits::default()).is_err()
    );
    assert_eq!(previous, saved);
    let reloaded = ConfigurationSnapshot::prepare(
        "loglevel=debug\nport=1234",
        &[],
        &[],
        ParseLimits::default(),
    )
    .unwrap();
    assert!(!previous.requires_restart(&reloaded));
    let changed =
        ConfigurationSnapshot::prepare("port=4321", &[], &[], ParseLimits::default()).unwrap();
    assert!(previous.requires_restart(&changed));
    let tunnel = "[a]\ntype=client\nport=1234\ndestination=a.i2p";
    let limits = ParseLimits {
        entries: 3,
        ..ParseLimits::default()
    };
    assert_eq!(
        ConfigurationSnapshot::prepare("", &[tunnel], &["--loglevel=debug"], limits).unwrap_err(),
        ConfigError::Limit
    );
    let limits = ParseLimits {
        bytes: tunnel.len(),
        ..ParseLimits::default()
    };
    assert_eq!(
        ConfigurationSnapshot::prepare("port=1", &[tunnel], &[], limits).unwrap_err(),
        ConfigError::Limit
    );
}
