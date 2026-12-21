use ghosts_i2p_core::config::*;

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
    assert!(client.explicit_peers.is_empty());
    assert!(client.trusted_routers.is_empty());
    assert_eq!(client.tags_to_send, 40);
    assert_eq!(
        (client.ratchet_inbound_tags, client.ratchet_outbound_tags),
        (0, 0)
    );
    assert!(client.inbound_random_key.is_none() && client.outbound_random_key.is_none());
    assert!(client.inbound_nickname.is_none() && client.outbound_nickname.is_none());
    assert!(client.dont_publish_lease_set.is_none());
    assert_eq!(client.lease_set_type, 3);
    assert!(client.lease_set_priv_key.is_none());
    assert_eq!(client.lease_set_auth_type, 0);
    assert!(client.lease_set_client_dh.is_empty() && client.lease_set_client_psk.is_empty());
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
fn every_destination_parameter_is_classified_as_supported_schema() {
    let mut unique = std::collections::BTreeSet::new();
    for key in DESTINATION_OPTIONS.lines() {
        assert!(unique.insert(key));
        assert_eq!(destination_option_status(key), OptionStatus::Supported);
    }
    assert_eq!(unique.len(), 34);
    for key in [
        "i2cp.leaseSetClient.dh",
        "i2cp.leaseSetClient.dh.123",
        "i2cp.leaseSetClient.psk",
        "i2cp.leaseSetClient.psk.001",
    ] {
        assert_eq!(destination_option_status(key), OptionStatus::Supported);
    }
    for key in [
        "i2cp.leaseSetClient.dh.",
        "i2cp.leaseSetClient.dh.typo",
        "i2cp.leaseSetClient.dh.123456789",
        "i2cp.leaseSetClient.psk.typo",
        "i2p.streaming.typo",
        "inbound.lenght",
    ] {
        assert_eq!(destination_option_status(key), OptionStatus::Unknown);
    }
}

#[test]
fn destination_extended_schema_parses_validates_and_gates_runtime_policy() {
    const HASH1: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
    const HASH2: &str = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";
    const KEY16: &str = "AQEBAQEBAQEBAQEBAQEBAQ==";
    const KEY32: &str = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";
    let dh_text = format!(
        "explicitPeers={HASH1}\ntrustedRouters={HASH2}\ninbound.randomKey={KEY16}\noutbound.randomKey={KEY32}\ncrypto.tagsToSend=64\ncrypto.ratchet.inboundTags=32\ncrypto.ratchet.outboundTags=24\ninbound.nickname=inbound-name\noutbound.nickname=outbound-name\ni2cp.dontPublishLeaseSet=true\ni2cp.leaseSetType=5\ni2cp.leaseSetAuthType=1\ni2cp.leaseSetClient.dh=client:{HASH1}\ni2cp.leaseSetClient.dh.2=second:{HASH2}"
    );
    let options = DestinationOptions::parse(&dh_text, ParseLimits::default(), false).unwrap();
    assert_eq!(options.explicit_peers[0].as_bytes(), &[1u8; 32]);
    assert_eq!(options.trusted_routers[0].as_bytes(), &[2u8; 32]);
    assert_eq!(options.inbound_random_key, Some([1u8; 16]));
    assert_eq!(options.outbound_random_key, Some([2u8; 16]));
    assert_eq!(
        (
            options.tags_to_send,
            options.ratchet_inbound_tags,
            options.ratchet_outbound_tags
        ),
        (64, 32, 24)
    );
    assert_eq!(options.inbound_nickname.as_deref(), Some("inbound-name"));
    assert_eq!(options.outbound_nickname.as_deref(), Some("outbound-name"));
    assert_eq!(options.dont_publish_lease_set, Some(true));
    assert_eq!(options.lease_set_type, 5);
    assert_eq!(options.lease_set_auth_type, 1);
    assert_eq!(options.lease_set_client_dh.len(), 2);
    assert_eq!(options.lease_set_client_dh[0].name, "client");
    assert_eq!(options.lease_set_client_dh[0].key, [1u8; 32]);
    assert_eq!(options.require_runtime_support(), Ok(()));
    let debug = format!("{options:?}");
    assert!(!debug.contains(HASH1) && !debug.contains("client") && debug.contains("redacted"));

    let psk_text = format!(
        "i2cp.leaseSetType=5\ni2cp.leaseSetAuthType=2\ni2cp.leaseSetPrivKey={HASH1}\ni2cp.leaseSetClient.psk.001=client:{HASH2}"
    );
    let options = DestinationOptions::parse(&psk_text, ParseLimits::default(), true).unwrap();
    assert_eq!(options.lease_set_type, 5);
    assert_eq!(options.lease_set_auth_type, 2);
    assert_eq!(options.lease_set_priv_key, Some([1u8; 32]));
    assert_eq!(options.lease_set_client_psk[0].name, "client");
    assert_eq!(options.lease_set_client_psk[0].key, [2u8; 32]);
    assert_eq!(options.require_runtime_support(), Ok(()));

    let local_only = DestinationOptions::parse(
        "i2cp.dontPublishLeaseSet=true\ni2p.streaming.profile=2\ncrypto.tagsToSend=64\ncrypto.ratchet.inboundTags=48\ncrypto.ratchet.outboundTags=24",
        ParseLimits::default(),
        false,
    )
    .unwrap();
    assert_eq!(local_only.require_runtime_support(), Ok(()));
    let base = "[tunnel]\ntype=client\nport=6000\ndestination=example.i2p\n";
    let spec = &parse_tunnels(
        &format!("{base}explicitPeers={HASH1}"),
        ParseLimits::default(),
    )
    .unwrap()[0];
    assert_eq!(spec.require_runtime_support(), Ok(()));
    let policy = DestinationOptions::parse(
        &format!(
            "explicitPeers={HASH1}\ntrustedRouters={HASH2}\ninbound.randomKey={KEY16}\noutbound.randomKey={KEY32}"
        ),
        ParseLimits::default(),
        false,
    )
    .unwrap();
    assert_eq!(policy.require_runtime_support(), Ok(()));
    let nickname = DestinationOptions::parse(
        "inbound.nickname=inbound-name",
        ParseLimits::default(),
        false,
    )
    .unwrap();
    assert_eq!(nickname.require_runtime_support(), Ok(()));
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
        "crypto.tagsToSend=1025",
        "crypto.ratchet.inboundTags=23",
        "crypto.ratchet.inboundTags=801",
        "crypto.ratchet.outboundTags=801",
        "inbound.randomKey=AAAA",
        "inbound.randomKey=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB",
        "inbound.randomKey=AQEBAQEBAQEBAQEBAQEB",
        "i2cp.leaseSetPrivKey=AAAA",
        "i2cp.leaseSetClient.psk.1=client",
        "i2cp.leaseSetClient.psk.1=client:AAAA",
        "i2cp.leaseSetAuthType=1",
        "i2cp.leaseSetAuthType=2",
        "i2cp.leaseSetAuthType=3",
        "i2cp.leaseSetAuthType=1\ni2cp.leaseSetClient.psk.1=client:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
        "i2cp.leaseSetAuthType=0\ni2cp.leaseSetClient.psk.1=client:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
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
        "i2cp.leaseSetType=1",
        "i2cp.leaseSetType=7",
        "i2cp.leaseSetEncType=6,4",
        "i2cp.leaseSetEncType=4,0",
    ] {
        assert_eq!(
            DestinationOptions::parse(text, ParseLimits::default(), false).unwrap_err(),
            ConfigError::UnsupportedOption
        );
    }
    assert!(DestinationOptions::parse("i2cp.leaseSetType=3\ni2cp.leaseSetEncType=4\ni2cp.leaseSetAuthType=0\ni2p.streaming.dontSign=false", ParseLimits::default(), false).is_ok());
    let encrypted = DestinationOptions::parse(
        "i2cp.leaseSetType=5\ni2cp.leaseSetEncType=4\ni2cp.leaseSetAuthType=2\ni2cp.leaseSetClient.psk=client:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
        ParseLimits::default(),
        false,
    )
    .unwrap();
    assert_eq!(encrypted.lease_set_type, 5);
    assert_eq!(encrypted.require_runtime_support(), Ok(()));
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
    assert_eq!(specs[0].require_runtime_support(), Ok(()));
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
