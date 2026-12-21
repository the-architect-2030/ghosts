#[cfg(target_os = "linux")]
#[path = "../crates/ghosts-i2p-core/tests/support/storage_fixture.rs"]
mod support;
use ghosts_i2p::geoip::{Error, GeoIpDb};
use std::net::IpAddr;
use support::Fixture;

fn dataset() -> (Fixture, std::path::PathBuf) {
    let tmp = Fixture::new();
    let dir = tmp.path().join("geoip");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("GeoLite2-Country-Locations-en.csv"),
        "geoname_id,locale_code,continent_code,continent_name,country_iso_code,country_name,is_in_european_union\n\
         6252001,en,NA,\"North America\",US,\"United States\",0\n\
         2921044,en,EU,Europe,DE,Germany,1\n\
         6255149,en,NA,\"North America\",,,\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("GeoLite2-Country-Blocks-IPv4.csv"),
        "network,geoname_id,registered_country_geoname_id,represented_country_geoname_id,is_anonymous_proxy,is_satellite_provider\n\
         8.8.8.0/24,6252001,,,0,0\n\
         8.8.8.0/28,2921044,,,0,0\n\
         1.1.1.0/24,,6252001,,0,0\n\
         10.0.0.0/8,6252001,,,0,0\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("GeoLite2-Country-Blocks-IPv6.csv"),
        "network,geoname_id,registered_country_geoname_id,represented_country_geoname_id,is_anonymous_proxy,is_satellite_provider\n\
         2001:4860::/32,6252001,,,0,0\n",
    )
    .unwrap();
    (tmp, dir)
}

#[test]
fn offline_geoip_uses_longest_prefix_and_rejects_private_addresses() {
    let (_tmp, dir) = dataset();
    let db = GeoIpDb::load(&dir).unwrap();
    assert!(!db.is_empty());
    assert!(db.prefix_count() >= 4);
    assert_eq!(db.country_count(), 2);
    let lookup = |text: &str| {
        db.lookup_ip(text.parse::<IpAddr>().unwrap())
            .map(|country| (country.iso.as_str(), country.name.as_str()))
    };
    assert_eq!(lookup("8.8.8.8"), Some(("DE", "Germany")));
    assert_eq!(lookup("8.8.8.20"), Some(("US", "United States")));
    assert_eq!(lookup("1.1.1.1"), Some(("US", "United States")));
    assert_eq!(lookup("10.0.0.1"), None);
    assert_eq!(lookup("127.0.0.1"), None);
    assert_eq!(
        lookup("2001:4860:4860::8888"),
        Some(("US", "United States"))
    );
    assert_eq!(lookup("2001:db8::1"), None);
}

#[test]
fn bundled_offline_geoip_loads_without_network_or_files() {
    use std::sync::Arc;
    let db = GeoIpDb::load_bundled().unwrap();
    assert!(!db.is_empty());
    assert!(db.prefix_count() > 500_000);
    assert!(db.country_count() >= 240);
    let lookup = |text: &str| {
        db.lookup_ip(text.parse::<IpAddr>().unwrap())
            .map(|country| (country.iso.as_str(), country.name.as_str()))
    };
    assert_eq!(lookup("8.8.8.8"), Some(("US", "United States")));
    assert_eq!(lookup("1.1.1.1"), Some(("AU", "Australia")));
    assert_eq!(lookup("91.198.174.192"), Some(("NL", "Netherlands")));
    assert_eq!(lookup("185.248.14.220"), Some(("TR", "Turkey")));
    assert_eq!(lookup("2620:fe::fe"), Some(("US", "United States")));
    assert_eq!(lookup("2a00:1450:4001:81f::200e"), Some(("DE", "Germany")));
    assert_eq!(lookup("10.0.0.1"), None);
    assert_eq!(lookup("127.0.0.1"), None);
    assert_eq!(lookup("2001:db8::1"), None);
    let again = GeoIpDb::load_bundled().unwrap();
    assert!(Arc::ptr_eq(&db, &again));
}

#[test]
fn malformed_or_missing_geoip_dataset_fails_closed_without_paths() {
    let tmp = Fixture::new();
    let missing = tmp.path().join("none");
    assert_eq!(GeoIpDb::load(&missing).err(), Some(Error::MissingFiles));
    let dir = tmp.path().join("bad");
    std::fs::create_dir_all(&dir).unwrap();
    assert_eq!(GeoIpDb::load(&dir).err(), Some(Error::MissingFiles));
    std::fs::write(dir.join("GeoLite2-Country-Locations-en.csv"), "x\n").unwrap();
    std::fs::write(
        dir.join("GeoLite2-Country-Blocks-IPv4.csv"),
        "network,geoname_id\n8.8.8.0/24,1\n",
    )
    .unwrap();
    let err = GeoIpDb::load(&dir).unwrap_err();
    assert_eq!(err, Error::InvalidFormat);
    assert!(!err.to_string().contains("bad"));
}
