use ghosts_i2p_core::time::Timestamp;
use ghosts_i2p_protocol::{
    identity::{KeyRole, PrivateKeys},
    router_info::{
        BuildError, Options, RouterInfo, build_router_info_with_caps, build_unpublished,
    },
};
use std::time::Duration;

#[test]
fn deterministic_signed_prefix_and_no_transport_claims() {
    let keys = PrivateKeys::generate(KeyRole::Router).unwrap();
    let now = Timestamp::from_millis(42);
    let options = Options::from([("z", ""), ("a", "é")]);
    let bytes = build_unpublished(&keys, now, 2, &options).unwrap();
    assert_eq!(bytes, build_unpublished(&keys, now, 2, &options).unwrap());
    let info = RouterInfo::parse(&bytes).unwrap();
    assert_eq!(info.identity().ident_hash(), keys.identity().ident_hash());
    assert!(info.addresses().is_empty() && info.peers().is_empty());
    assert_eq!(
        &info.signed_bytes()[391..],
        b"\0\0\0\0\0\0\0\x2a\0\0\0\x1f\x01a=\x02\xc3\xa9;\x04caps=\x01U;\x05netId=\x012;\x01z=\0;"
    );
    info.verify_envelope(2, now, Duration::ZERO, Duration::ZERO)
        .unwrap();
    assert_eq!(
        info.x25519_encryption_key(),
        Some(*keys.encryption_key().public_key().as_bytes())
    );
}

#[test]
fn role_size_and_reserved_fields() {
    let now = Timestamp::from_millis(5);
    let dest = PrivateKeys::generate(KeyRole::Destination).unwrap();
    assert_eq!(
        build_unpublished(&dest, now, 2, &Options::new()).err(),
        Some(BuildError::WrongRole)
    );
    let keys = PrivateKeys::generate(KeyRole::Router).unwrap();
    for field in ["caps", "netId"] {
        assert_eq!(
            build_unpublished(&keys, now, 2, &Options::from([(field, "R")])).err(),
            Some(BuildError::ReservedProperty)
        );
    }
    let text = "x".repeat(256);
    let mut options = Options::from([("k", text.as_str())]);
    assert_eq!(
        build_unpublished(&keys, now, 2, &options).err(),
        Some(BuildError::InvalidString)
    );
    options.insert("k", &text[..255]);
    build_unpublished(&keys, now, 2, &options).unwrap();
    for name in ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j"] {
        options.insert(name, &text[..255]);
    }
    assert_eq!(
        build_unpublished(&keys, now, 2, &options).err(),
        Some(BuildError::Oversized)
    );
}

#[test]
fn explicit_router_caps_are_validated_and_bounded() {
    let keys = PrivateKeys::generate(KeyRole::Router).unwrap();
    let now = Timestamp::from_millis(9);
    for caps in ["U", "R", "Rf", "Uf"] {
        let bytes =
            build_router_info_with_caps(&keys, now, 2, &Options::new(), &[], true, caps).unwrap();
        let info = RouterInfo::parse(&bytes).unwrap();
        assert_eq!(info.capabilities(), Some(caps));
    }
    for caps in ["", "R f", "R;", "Rf;netId=2", &"R".repeat(17)] {
        assert_eq!(
            build_router_info_with_caps(&keys, now, 2, &Options::new(), &[], true, caps,).err(),
            Some(BuildError::InvalidString)
        );
    }
}
