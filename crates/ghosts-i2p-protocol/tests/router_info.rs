use ghosts_i2p_core::time::Timestamp;
use ghosts_i2p_crypto::modern::ed25519::Ed25519Private;
use ghosts_i2p_protocol::router_info::{
    MAX_RECORD_LEN, RouterInfo, RouterInfoError as Error, Transport,
};
use std::time::Duration;

// Literal wire fields, independent of the RouterInfo implementation. RFC 8032
// test 1 public key; sign the exact bytes with the M10 adapter.
fn record() -> Vec<u8> {
    let mut bytes = vec![0xab; 352];
    bytes.extend_from_slice(&[
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07,
        0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07,
        0x51, 0x1a,
    ]);
    bytes.extend_from_slice(&[5, 0, 4, 0, 7, 0, 4]);
    bytes.extend_from_slice(&1000u64.to_be_bytes());
    bytes.extend_from_slice(b"\x02\x05\0\0\0\0\0\0\0\0\x05NTCP2\0\x0a\x04caps=\x0246;");
    bytes.extend_from_slice(b"\x09\0\0\0\0\0\0\0\x01\x03XYZ\0\0");
    bytes.push(1);
    bytes.extend_from_slice(&[42; 32]);
    bytes.extend_from_slice(b"\0\x14\x04caps=\x02Rf;\x05netId=\x012;");
    let key = Ed25519Private::from_seed(&[
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c,
        0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae,
        0x7f, 0x60,
    ]);
    bytes.extend_from_slice(&key.sign(&bytes));
    bytes
}

#[test]
fn signed_boundaries_addresses_and_peers() {
    let bytes = record();
    let info = RouterInfo::parse(&bytes).unwrap();
    assert_eq!(info.published().millis(), 1000);
    assert_eq!(info.addresses().len(), 2);
    let first = &info.addresses()[0];
    assert_eq!(first.cost, 5);
    assert_eq!(first.transport, Transport::Ntcp2);
    assert_eq!(first.options["caps"], "46");
    assert_eq!(info.addresses()[1].transport, Transport::Unknown("XYZ"));
    assert_eq!(info.addresses()[1].expires.millis(), 1);
    assert_eq!(info.peers().len(), 1);
    assert_eq!(info.peers()[0].as_bytes(), &[42; 32]);
    assert_eq!(info.capabilities(), Some("Rf"));
    assert_eq!(info.signed_bytes(), &bytes[..bytes.len() - 64]);
    assert_eq!(info.signature(), &bytes[bytes.len() - 64..]);
}

#[test]
fn network_age_skew_and_signature_are_checked() {
    let mut bytes = record();
    let check = |data: &[u8], network, now| {
        RouterInfo::parse(data).unwrap().verify_envelope(
            network,
            Timestamp::from_millis(now),
            Duration::from_millis(100),
            Duration::from_millis(5),
        )
    };
    assert_eq!(check(&bytes, 2, 1100), Ok(()));
    assert_eq!(check(&bytes, 2, 995), Ok(()));
    assert_eq!(check(&bytes, 2, 1101), Err(Error::Expired));
    assert_eq!(check(&bytes, 2, 994), Err(Error::Future));
    assert_eq!(check(&bytes, 3, 1000), Err(Error::WrongNetwork));
    for i in [400, bytes.len() - 1] {
        bytes[i] ^= 1;
        assert_eq!(check(&bytes, 2, 1000), Err(Error::InvalidSignature));
        bytes[i] ^= 1;
    }
}

#[test]
fn rejects_all_truncations_and_suffixes() {
    let mut bytes = record();
    for end in 0..bytes.len() {
        assert!(RouterInfo::parse(&bytes[..end]).is_err(), "{end}");
    }
    bytes.push(0);
    assert_eq!(RouterInfo::parse(&bytes).err(), Some(Error::TrailingBytes));
    assert_eq!(
        RouterInfo::parse(&[0; MAX_RECORD_LEN + 1]).err(),
        Some(Error::Oversized)
    );
}

#[test]
fn mappings_are_local_and_strict() {
    let bytes = record();
    let start = bytes.len() - 86;
    for (at, value, expected) in [
        (start + 7, b'!', Error::InvalidMapping),
        (start + 11, b'!', Error::InvalidMapping),
        (start + 1, 19, Error::Truncated),
        (start + 1, 255, Error::Truncated),
        (410, 255, Error::InvalidString),
    ] {
        let mut bad = bytes.clone();
        bad[at] = value;
        assert_eq!(RouterInfo::parse(&bad).err(), Some(expected), "{at}");
    }
    let mut duplicate = bytes;
    duplicate.copy_within(start + 2..start + 12, start + 12);
    assert_eq!(
        RouterInfo::parse(&duplicate).err(),
        Some(Error::DuplicateOption)
    );
}

#[test]
fn maximum_size_and_corrupt_counts() {
    let mut bytes = record();
    for i in [399, bytes.len() - 86 - 32 - 1] {
        let mut bad = bytes.clone();
        bad[i] = 255;
        assert!(RouterInfo::parse(&bad).is_err());
    }
    // Fill the options mapping with distinct 255-byte values and one tail.
    let start = bytes.len() - 86;
    let mut extra = vec![];
    while bytes.len() + extra.len() < MAX_RECORD_LEN {
        let n = (MAX_RECORD_LEN - bytes.len() - extra.len() - 5).min(255);
        extra.extend_from_slice(&[1, b'a' + (extra.len() / 260) as u8, b'=', n as u8]);
        extra.resize(extra.len() + n, b'x');
        extra.push(b';');
    }
    bytes[start..start + 2].copy_from_slice(&((20 + extra.len()) as u16).to_be_bytes());
    bytes.splice(start + 2..start + 2, extra);
    assert_eq!(bytes.len(), MAX_RECORD_LEN);
    RouterInfo::parse(&bytes).unwrap();
}

#[test]
fn invalid_certificates_and_weak_signing_keys_are_rejected() {
    let mut data = record();
    data[386] = 3;
    assert_eq!(
        RouterInfo::parse(&data).err(),
        Some(Error::InvalidCertificate)
    );
    data[386] = 4;
    // The encoded identity point is not a valid Ed25519 signing key.
    data[352..384].fill(0);
    data[352] = 1;
    let sig = data.len() - 64;
    data[sig..].fill(0);
    data[sig] = 1;
    let info = RouterInfo::parse(&data).unwrap();
    assert_eq!(
        info.verify_envelope(2, info.published(), Duration::ZERO, Duration::ZERO),
        Err(Error::InvalidSignature)
    );
}

#[test]
fn address_mapping_cannot_consume_the_next_address_or_repeat_a_key() {
    let mut data = record();
    let mapping = data
        .windows(6)
        .position(|bytes| bytes == b"\x04caps=")
        .unwrap();
    data[mapping - 1] = 9;
    assert_eq!(RouterInfo::parse(&data).err(), Some(Error::Truncated));
    data[mapping - 1] = 20;
    let repeated = data[mapping..mapping + 10].to_vec();
    data.splice(mapping..mapping, repeated);
    assert_eq!(RouterInfo::parse(&data).err(), Some(Error::DuplicateOption));
}

#[test]
fn signed_builder_serializes_addresses_and_rejects_invalid_entries() {
    use ghosts_i2p_core::encoding::{Limits, base64_encode};
    use ghosts_i2p_protocol::identity::{KeyRole, PrivateKeys};
    use ghosts_i2p_protocol::router_info::{BuildAddress, Options, build_router_info};
    let b64 = |bytes: &[u8]| {
        let mut out = [0u8; 44];
        let n = base64_encode(
            bytes,
            &mut out,
            Limits {
                input: 32,
                output: 44,
            },
        )
        .unwrap();
        String::from_utf8(out[..n].to_vec()).unwrap()
    };
    let keys = PrivateKeys::generate(KeyRole::Router).unwrap();
    let static_text = b64(&[1; 32]);
    let intro_text = b64(&[3; 32]);
    let mut options = Options::new();
    options.insert("host", "8.8.8.8");
    options.insert("i", intro_text.as_str());
    options.insert("port", "12345");
    options.insert("s", static_text.as_str());
    options.insert("v", "2");
    let now = Timestamp::from_millis(1_000_000);
    let addresses = [BuildAddress {
        cost: 3,
        expires: Timestamp::from_millis(0),
        transport: "SSU2",
        options: options.clone(),
    }];
    let record = build_router_info(&keys, now, 2, &Options::new(), &addresses).unwrap();
    let info = RouterInfo::parse(&record).unwrap();
    info.verify_envelope(2, now, Duration::ZERO, Duration::ZERO)
        .unwrap();
    assert_eq!(info.capabilities(), Some("R"));
    assert_eq!(info.addresses().len(), 1);
    assert!(info.addresses()[0].check(now).is_ok());
    let mut bad = options.clone();
    bad.insert("v", "9");
    let bad_address = [BuildAddress {
        cost: 3,
        expires: Timestamp::from_millis(0),
        transport: "SSU2",
        options: bad,
    }];
    assert_eq!(
        build_router_info(&keys, now, 2, &Options::new(), &bad_address).err(),
        Some(ghosts_i2p_protocol::router_info::BuildError::InvalidAddress)
    );
}

#[test]
fn hybrid_x25519_identity_exposes_static_key() {
    let mut bytes = record();
    bytes[..32].fill(1);
    bytes[390] = 6; // ML-KEM-768 hybrid crypto key type
    let parsed = RouterInfo::parse(&bytes).unwrap();
    assert_eq!(
        parsed.identity().crypto_key_type().ml_kem_variant(),
        Some(ghosts_i2p_crypto::ml_kem::MlKemVariant::MlKem768)
    );
    assert_eq!(parsed.x25519_encryption_key(), Some([1; 32]));
}

#[test]
fn unpublished_transport_stub_keeps_unreachable_caps() {
    use ghosts_i2p_core::encoding::{Limits, base64_encode};
    use ghosts_i2p_protocol::identity::{KeyRole, PrivateKeys};
    use ghosts_i2p_protocol::router_info::{BuildAddress, Options, RouterInfo, build_router_info};
    let mut out = [0u8; 44];
    let n = base64_encode(
        &[0x77; 32],
        &mut out,
        Limits {
            input: 32,
            output: 44,
        },
    )
    .unwrap();
    let static_key = String::from_utf8(out[..n].to_vec()).unwrap();
    let keys = PrivateKeys::generate(KeyRole::Router).unwrap();
    let options = Options::from([("caps", "4"), ("s", static_key.as_str()), ("v", "2")]);
    let addresses = [BuildAddress {
        cost: 14,
        expires: Timestamp::from_millis(0),
        transport: "NTCP2",
        options,
    }];
    let now = Timestamp::from_millis(1_800_000_000_000);
    let record = build_router_info(&keys, now, 2, &Options::new(), &addresses).unwrap();
    let info = RouterInfo::parse(&record).unwrap();
    assert_eq!(info.capabilities(), Some("U"));
    assert_eq!(info.addresses().len(), 1);
    assert!(info.addresses()[0].check(now).is_ok());
}
