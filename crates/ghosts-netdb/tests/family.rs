use ghosts_core::{
    family::{normalize_name, parse_list},
    time::Timestamp,
    wire::RouterHash,
};
use ghosts_netdb::family::{FamilyCertificates, FamilyError, FamilySigner};
use ghosts_protocol::{
    identity::{KeyRole, PrivateKeys},
    router_info::{Options, RouterInfo, build_unpublished},
};

const REAL_FAMILY_CERT: &str = include_str!("fixtures/family_i2pd_dev.crt");
const RFC_SCALAR: &str = "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721";

fn scalar() -> [u8; 32] {
    std::array::from_fn(|index| {
        u8::from_str_radix(&RFC_SCALAR[2 * index..2 * index + 2], 16).expect("hex")
    })
}

fn identity() -> (PrivateKeys, RouterHash) {
    let keys = PrivateKeys::generate(KeyRole::Router).unwrap();
    let hash = RouterHash::from_bytes(*keys.identity().ident_hash().as_bytes());
    (keys, hash)
}

fn claimed_router(keys: &PrivateKeys, family: Option<(&str, &str)>) -> Vec<u8> {
    let mut options = Options::new();
    if let Some((name, signature)) = family {
        options.insert("family", name);
        options.insert("family.sig", signature);
    }
    build_unpublished(
        keys,
        Timestamp::from_seconds(1_700_000_000).unwrap(),
        2,
        &options,
    )
    .unwrap()
}

#[test]
fn family_names_and_lists_are_bounded_and_case_insensitive() {
    assert_eq!(normalize_name("MyFamily-1").unwrap(), "myfamily-1");
    assert_eq!(normalize_name("a.b_c").unwrap(), "a.b_c");
    assert!(normalize_name("").is_err());
    assert!(normalize_name(&"a".repeat(69)).is_err());
    assert!(normalize_name("bad name").is_err());
    assert!(normalize_name("bad/name").is_err());
    assert!(normalize_name("../x").is_err());
    assert_eq!(
        parse_list("MyFamily, Other-Family").unwrap(),
        vec!["myfamily".to_owned(), "other-family".to_owned()]
    );
    assert!(parse_list("").unwrap().is_empty());
    assert!(parse_list("a,a").is_err());
    assert!(parse_list("a,").is_err());
    assert!(parse_list(",a").is_err());
    assert!(
        parse_list(
            &(0..65)
                .map(|i| format!("f{i}"))
                .collect::<Vec<_>>()
                .join(",")
        )
        .is_err()
    );
}

#[test]
fn family_certificate_creation_signing_and_verification() {
    let signer = FamilySigner::from_scalar_bytes(&scalar()).unwrap();
    let public = signer.public_key();
    assert_eq!(public[0], 0x04);
    let pem = signer
        .create_certificate_pem("MyFamily", 1_700_000_000, 1_800_000_000)
        .unwrap();
    let mut certs = FamilyCertificates::new();
    assert_eq!(certs.add_pem_certificate(&pem).unwrap(), "myfamily");
    assert!(certs.contains("MYFAMILY"));
    assert_eq!(certs.len(), 1);
    assert!(certs.public_key_matches("myfamily", &public));
    let mut wrong = public;
    wrong[64] ^= 1;
    assert!(!certs.public_key_matches("myfamily", &wrong));
    assert_eq!(
        certs.add_pem_certificate(&pem).err(),
        Some(FamilyError::Duplicate)
    );

    let (keys, hash) = identity();
    let signature = signer.sign_claim("MyFamily", &hash).unwrap();
    let record = claimed_router(&keys, Some(("MyFamily", &signature)));
    let info = RouterInfo::parse(&record).unwrap();
    assert_eq!(info.family(), Some("MyFamily"));
    assert_eq!(certs.verify_router(&info), Ok(Some("myfamily".to_owned())));

    // Case-insensitive claim name with the same signed bytes? The signed bytes
    // are lowercase, so an uppercase property verifies after normalization.
    let upper_record = claimed_router(&keys, Some(("MYFAMILY", &signature)));
    let upper = RouterInfo::parse(&upper_record).unwrap();
    assert_eq!(certs.verify_router(&upper), Ok(Some("myfamily".to_owned())));

    // Unknown certified families are unverified; signature/name mismatches for
    // a known family fail closed.
    let (other_keys, other_hash) = identity();
    let unknown_family = claimed_router(&other_keys, Some(("other", &signature)));
    assert_eq!(
        certs.verify_router(&RouterInfo::parse(&unknown_family).unwrap()),
        Ok(None)
    );
    let wrong_sig = signer.sign_claim("other", &other_hash).unwrap();
    let wrong_sig_record = claimed_router(&other_keys, Some(("myfamily", &wrong_sig)));
    assert_eq!(
        certs.verify_router(&RouterInfo::parse(&wrong_sig_record).unwrap()),
        Err(FamilyError::Signature)
    );

    // Tampering, bad base64 and missing signatures never grant membership.
    let mut bad_signature = signature.into_bytes();
    bad_signature[0] = if bad_signature[0] == b'A' { b'B' } else { b'A' };
    let bad_signature = String::from_utf8(bad_signature).unwrap();
    let tampered = claimed_router(&keys, Some(("myfamily", &bad_signature)));
    assert_eq!(
        certs.verify_router(&RouterInfo::parse(&tampered).unwrap()),
        Err(FamilyError::Signature)
    );
    let truncated = claimed_router(&keys, Some(("myfamily", "AAAA")));
    assert_eq!(
        certs.verify_router(&RouterInfo::parse(&truncated).unwrap()),
        Err(FamilyError::Signature)
    );
    let no_sig = claimed_router(&keys, None);
    assert_eq!(
        certs.verify_router(&RouterInfo::parse(&no_sig).unwrap()),
        Ok(None)
    );
    let family_only = {
        let mut options = Options::new();
        options.insert("family", "myfamily");
        build_unpublished(
            &keys,
            Timestamp::from_seconds(1_700_000_000).unwrap(),
            2,
            &options,
        )
        .unwrap()
    };
    assert_eq!(
        certs.verify_router(&RouterInfo::parse(&family_only).unwrap()),
        Ok(None)
    );
    // Unknown certified family is unverified, not a membership.
    let unknown_sig = signer.sign_claim("unknown", &hash).unwrap();
    let unknown = claimed_router(&keys, Some(("unknown", &unknown_sig)));
    assert_eq!(
        certs.verify_router(&RouterInfo::parse(&unknown).unwrap()),
        Ok(None)
    );
}

#[test]
fn family_private_key_pem_round_trips_and_rejects_malformed_input() {
    let signer = FamilySigner::from_scalar_bytes(&scalar()).unwrap();
    let pem = signer.to_pem();
    let loaded = FamilySigner::from_pem(&pem).unwrap();
    assert_eq!(loaded.public_key(), signer.public_key());
    let (_, hash) = identity();
    assert_eq!(
        loaded.sign_claim("demo", &hash).unwrap(),
        signer.sign_claim("demo", &hash).unwrap()
    );
    assert_eq!(
        FamilySigner::from_pem("not a key").err(),
        Some(FamilyError::Pem)
    );
    assert_eq!(
        FamilySigner::from_pem(
            "-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n"
        )
        .err(),
        Some(FamilyError::Key)
    );
    assert!(signer.create_certificate_pem("demo", 10, 10).is_err());
    assert!(signer.create_certificate_pem("bad name", 10, 20).is_err());
    // GeneralizedTime path for dates outside 1950..=2049.
    let long = signer
        .create_certificate_pem("long-lived", 4_102_444_800, 7_258_118_400)
        .unwrap();
    let mut certs = FamilyCertificates::new();
    assert_eq!(certs.add_pem_certificate(&long).unwrap(), "long-lived");
}

#[test]
fn real_contrib_family_certificate_parses() {
    let mut certs = FamilyCertificates::new();
    assert_eq!(
        certs.add_pem_certificate(REAL_FAMILY_CERT).unwrap(),
        "i2pd-dev"
    );
    assert!(certs.contains("i2pd-dev"));
    let mut bad = FamilyCertificates::new();
    assert!(bad.add_pem_certificate("not a certificate").is_err());
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "../../ghosts-core/tests/support/storage_fixture.rs"]
mod fixture;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn family_certificate_directory_loading_is_bounded_and_fail_closed() {
    use std::fs::DirBuilder;
    use std::os::unix::fs::DirBuilderExt;
    let tmp = fixture::Fixture::new();
    let root = tmp.path().join("certs");
    let family = root.join("family");
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&family)
        .unwrap();
    let signer = FamilySigner::from_scalar_bytes(&scalar()).unwrap();
    let pem = signer
        .create_certificate_pem("dirfamily", 1_700_000_000, 1_800_000_000)
        .unwrap();
    std::fs::write(family.join("dirfamily.crt"), &pem).unwrap();
    std::fs::write(family.join("ignored.txt"), "not a cert").unwrap();
    let certs = FamilyCertificates::load_directory(&root).unwrap();
    assert!(certs.contains("dirfamily"));
    assert_eq!(certs.len(), 1);

    // Missing directory yields an empty store.
    let missing = FamilyCertificates::load_directory(&tmp.path().join("absent")).unwrap();
    assert!(missing.is_empty());

    // Malformed .crt files fail closed instead of being silently skipped.
    std::fs::write(family.join("broken.crt"), "not a certificate").unwrap();
    assert_eq!(
        FamilyCertificates::load_directory(&root).err(),
        Some(FamilyError::Pem)
    );
    let _ = pem;
}
