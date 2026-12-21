use ghosts_i2p_core::config::{
    ConfigError, ConfigurationSnapshot, ParseLimits, parse_torrent_tunnels, parse_tunnels,
    parse_tunnels_config,
};

const TORRENTS: &str = "[Torrents]\ntype=torrents\ntorrentsdir=/var/lib/ghosts-i2p/torrents\n";

#[test]
fn torrent_tunnel_schema_parses_defaults_and_explicit_fields()
-> Result<(), Box<dyn std::error::Error>> {
    let parsed = parse_tunnels_config(
        "[TCP]\ntype=client\nport=6000\ndestination=example.i2p\n\n[Torrents]\ntype=torrents\ntorrentsdir=/var/lib/ghosts-i2p/torrents\n",
        ParseLimits::default(),
    )?;
    assert_eq!(parsed.tcp.len(), 1);
    assert_eq!(parsed.torrents.len(), 1);
    let spec = &parsed.torrents[0];
    assert_eq!(spec.name, "Torrents");
    assert_eq!(spec.torrents_dir, "/var/lib/ghosts-i2p/torrents");
    assert_eq!(spec.keys, "transient");
    assert_eq!(spec.signature_type, 7);
    assert!(spec.trackers.is_empty());
    assert!(spec.dht);
    assert_eq!(spec.dht_file, "");
    assert!(spec.web);
    assert_eq!(spec.rpc_port, 0);
    assert_eq!(spec.rpc_path, "");
    assert_eq!(
        spec.rpc_address,
        "127.0.0.1".parse::<std::net::IpAddr>().unwrap()
    );
    assert!(!spec.rpc_auth);
    assert_eq!(spec.rpc_user, "");
    assert_eq!(spec.rpc_pass, "");
    assert!(spec.destination_options.answer_pings);
    assert_eq!(spec.require_runtime_support(), Ok(()));
    let debug = format!("{spec:?}");
    assert!(!debug.contains("torrents"));
    assert!(!debug.contains("127.0.0.1"));

    let text = "[Torrents]\ntype=torrents\ntorrentsdir=/srv/torrents\nkeys=torrents.keys\ntrackers=http://tracker.i2p:7070/announce, udp://bad/\n";
    assert!(parse_tunnels_config(text, ParseLimits::default()).is_err());
    let text = "[Torrents]\ntype=torrents\ntorrentsdir=/srv/torrents\nkeys=torrents.keys\ntrackers=http://a.i2p:7070/announce,udp://b.i2p/announce,http://a.i2p:7070/announce\ndht=false\ndhtfile=/srv/dht.dat\nweb=false\nrpcport=7070\nrpcpath=torrents\nrpcaddress=127.0.0.2\nrpcauth=true\nrpcuser=alice\nrpcpass=secret\ninbound.length=2\noutbound.length=3\ni2p.streaming.profile=2\n";
    let parsed = parse_tunnels_config(text, ParseLimits::default())?;
    let spec = &parsed.torrents[0];
    assert_eq!(spec.keys, "torrents.keys");
    assert_eq!(
        spec.trackers,
        ["http://a.i2p:7070/announce", "udp://b.i2p/announce"]
    );
    assert!(!spec.dht);
    assert_eq!(spec.dht_file, "/srv/dht.dat");
    assert!(!spec.web);
    assert_eq!(spec.rpc_port, 7070);
    assert_eq!(spec.rpc_path, "torrents");
    assert_eq!(
        spec.rpc_address,
        "127.0.0.2".parse::<std::net::IpAddr>().unwrap()
    );
    assert!(spec.rpc_auth);
    assert_eq!(spec.rpc_user, "alice");
    assert_eq!(spec.rpc_pass, "secret");
    assert_eq!(spec.destination_options.profile, 2);
    let debug = format!("{spec:?}");
    for secret in [
        "/srv/torrents",
        "torrents.keys",
        "/srv/dht.dat",
        "alice",
        "secret",
        "tracker.i2p",
    ] {
        assert!(!debug.contains(secret), "debug leaked {secret}: {debug}");
    }
    assert_eq!(
        parse_torrent_tunnels(text, ParseLimits::default())?.len(),
        1
    );
    // Dedicated torrents parser rejects mixed TCP sections fail-closed.
    assert_eq!(
        parse_torrent_tunnels(
            "[TCP]\ntype=client\nport=6000\ndestination=example.i2p\n",
            ParseLimits::default()
        )
        .unwrap_err(),
        ConfigError::UnsupportedOption
    );
    Ok(())
}

#[test]
fn torrents_sections_fail_closed_on_bad_schema_keys_and_bounds() {
    for bad in [
        "[T]\ntype=torrents\n",
        "[T]\ntype=torrents\ntorrentsdir=\n",
        "[T]\ntype=torrents\ntorrentsdir=/tmp\nunknown=1\n",
        "[T]\ntype=torrents\ntorrentsdir=/tmp\nsignaturetype=0\n",
        "[T]\ntype=torrents\ntorrentsdir=/tmp\nsignaturetype=11\n",
        "[T]\ntype=torrents\ntorrentsdir=/tmp\nsignaturetype=abc\n",
        "[T]\ntype=torrents\ntorrentsdir=/tmp\ndht=yes\n",
        "[T]\ntype=torrents\ntorrentsdir=/tmp\nweb=no\n",
        "[T]\ntype=torrents\ntorrentsdir=/tmp\nrpcport=70000\n",
        "[T]\ntype=torrents\ntorrentsdir=/tmp\nrpcpath=/absolute\n",
        "[T]\ntype=torrents\ntorrentsdir=/tmp\nrpcpath=/bad path\n",
        "[T]\ntype=torrents\ntorrentsdir=/tmp\nrpcaddress=not-an-ip\n",
        "[T]\ntype=torrents\ntorrentsdir=/tmp\nrpcauth=true\n",
        "[T]\ntype=torrents\ntorrentsdir=/tmp\nrpcauth=true\nrpcuser=a:b\nrpcpass=x\n",
        "[T]\ntype=torrents\ntorrentsdir=/tmp\ntrackers=ftp://a.i2p/x\n",
        "[T]\ntype=torrents\ntorrentsdir=/tmp\ntrackers=http:///x\n",
        "[T]\ntype=torrents\ntorrentsdir=/tmp\ntrackers=http://a.i2p:99999/x\n",
        "[T]\ntype=torrents\ntorrentsdir=/tmp\ntrackers=http://a.i2p:0/x\n",
        "[T]\ntype=torrents\ntorrentsdir=/tmp\ninbound.length=0\n",
        "[T]\ntype=torrents\ntorrentsdir=/tmp\ni2cp.leaseSetEncType=6\n",
        "[T]\ntype=torrents\ntorrentsdir=/tmp\nkeys=bad key\n",
    ] {
        assert!(parse_tunnels(bad, ParseLimits::default()).is_err());
        assert!(parse_tunnels_config(bad, ParseLimits::default()).is_err());
    }
    let duplicate_keys = "[A]\ntype=torrents\ntorrentsdir=/a\nkeys=shared.keys\n[B]\ntype=torrents\ntorrentsdir=/b\nkeys=shared.keys\n";
    assert_eq!(
        parse_tunnels_config(duplicate_keys, ParseLimits::default()).unwrap_err(),
        ConfigError::InvalidValue
    );
    // Transient tunnels may coexist because each gets an independent destination.
    let transient = "[A]\ntype=torrents\ntorrentsdir=/a\n[B]\ntype=torrents\ntorrentsdir=/b\n";
    assert_eq!(
        parse_tunnels_config(transient, ParseLimits::default())
            .unwrap()
            .torrents
            .len(),
        2
    );
    let mut many = String::from("[T]\ntype=torrents\ntorrentsdir=/tmp\ntrackers=");
    for i in 0..65 {
        if i != 0 {
            many.push(',');
        }
        many.push_str(&format!("http://t{i}.i2p/announce"));
    }
    assert_eq!(
        parse_tunnels_config(&many, ParseLimits::default()).unwrap_err(),
        ConfigError::Limit
    );
    // Legacy parse_tunnels still rejects torrents sections rather than dropping them.
    assert_eq!(
        parse_tunnels(TORRENTS, ParseLimits::default()).unwrap_err(),
        ConfigError::UnsupportedOption
    );
}

#[test]
fn snapshots_include_torrent_tunnels_and_restart_plan() {
    let first =
        ConfigurationSnapshot::prepare("", &[TORRENTS], &[], ParseLimits::default()).unwrap();
    assert_eq!(first.tunnels.len(), 0);
    assert_eq!(first.torrent_tunnels.len(), 1);
    assert_eq!(
        first.torrent_tunnels[0].torrents_dir,
        "/var/lib/ghosts-i2p/torrents"
    );
    let changed = ConfigurationSnapshot::prepare(
        "",
        &["[Torrents]\ntype=torrents\ntorrentsdir=/var/lib/ghosts-i2p/other\n"],
        &[],
        ParseLimits::default(),
    )
    .unwrap();
    assert!(first.requires_restart(&changed));
    let same =
        ConfigurationSnapshot::prepare("", &[TORRENTS], &[], ParseLimits::default()).unwrap();
    assert!(!first.requires_restart(&same));
    // Duplicate section name across tunnel files remains rejected across kinds.
    let collision = ConfigurationSnapshot::prepare(
        "",
        &[
            "[Same]\ntype=client\nport=6000\ndestination=example.i2p\n",
            "[Same]\ntype=torrents\ntorrentsdir=/tmp\n",
        ],
        &[],
        ParseLimits::default(),
    );
    assert!(collision.is_err());
    let duplicate_keys = ConfigurationSnapshot::prepare(
        "",
        &[
            "[A]\ntype=torrents\ntorrentsdir=/a\nkeys=same.keys\n",
            "[B]\ntype=torrents\ntorrentsdir=/b\nkeys=same.keys\n",
        ],
        &[],
        ParseLimits::default(),
    );
    assert!(duplicate_keys.is_err());
    // Old snapshot constructor shape still parses plain tunnels.
    let plain = ConfigurationSnapshot::prepare("", &[], &[], ParseLimits::default()).unwrap();
    assert!(plain.tunnels.is_empty() && plain.torrent_tunnels.is_empty());
}
