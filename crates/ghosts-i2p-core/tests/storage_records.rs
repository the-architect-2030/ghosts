use ghosts_i2p_core::storage::*;

#[test]
fn relative_paths_reject_unix_windows_and_archive_escape_forms() {
    for value in [
        "",
        "/root",
        "../x",
        "x/../y",
        "x/./y",
        "./x",
        "x//y",
        "x/",
        "C:/x",
        "C:\\x",
        "\\\\server\\share",
        "x\0y",
        "x\ny",
        "x/CON.txt",
        "NUL",
        "com1.dat",
        "LPT9",
        "x.",
        "x ",
    ] {
        assert!(
            RelativePath::new(value).is_err(),
            "rejected form not enforced"
        );
    }
    for value in ["keys.dat", "netdb/router.bin", "目录/路由", ".cache/item"] {
        assert_eq!(RelativePath::new(value).unwrap().as_str(), value);
    }
    assert!(RelativePath::new(&"a".repeat(256)).is_err());
    assert!(RelativePath::new(&vec!["a"; 33].join("/")).is_err());
    assert!(RelativePath::new(&vec!["a".repeat(200); 32].join("/")).is_err());
}

#[test]
fn record_keys_are_flat_and_cannot_address_control_files() {
    for key in [
        "../keys",
        "netdb/item",
        ".ghosts-i2p-lock",
        ".ghosts-i2p-format",
        ".ghosts-i2p-tmp-1",
        "C:keys",
    ] {
        assert!(RecordKey::new(key).is_err());
    }
    let key = RecordKey::new("SECRET-PATH").unwrap();
    assert_eq!(key.as_str(), "SECRET-PATH");
    assert!(!format!("{key:?}").contains("SECRET-PATH"));
    assert!(
        !format!("{:?}", RelativePath::new("SECRET-PATH/secret").unwrap()).contains("SECRET-PATH")
    );
}

#[test]
fn record_header_layout_and_borrowed_payload_are_explicit() {
    let mut output = [0xcc; 64];
    let size = encode_record(0x1234, b"payload", &mut output, 7).unwrap();
    assert_eq!(size, 31);
    assert_eq!(
        &output[..20],
        b"GHOSTS-I2PDB\x00\x01\x12\x34\x00\x00\x00\x07"
    );
    assert!(output[size..].iter().all(|byte| *byte == 0xcc));
    let record = decode_record(&output[..size], 0x1234, 7).unwrap();
    assert_eq!(record.payload(), b"payload");
    assert_eq!(record.payload().as_ptr(), output[HEADER_LEN..].as_ptr());
    assert!(!format!("{record:?}").contains("payload"));
    assert!(matches!(
        decode_record(&output[..size], 1, 7),
        Err(StorageError::WrongKind)
    ));
}

#[test]
fn every_record_truncation_and_single_byte_corruption_is_rejected() {
    let mut bytes = [0; HEADER_LEN + 12];
    let size = encode_record(7, b"literal-data", &mut bytes, 12).unwrap();
    for length in 0..size {
        assert!(decode_record(&bytes[..length], 7, 12).is_err());
    }
    for index in 0..size {
        let mut mutated = bytes;
        mutated[index] ^= 1;
        assert!(decode_record(&mutated[..size], 7, 12).is_err());
    }
    let mut extra = bytes.to_vec();
    extra.push(0);
    assert!(decode_record(&extra, 7, 13).is_err());
    let mut huge_length = bytes;
    huge_length[16..20].fill(0xff);
    assert!(decode_record(&huge_length, 7, 12).is_err());
}

#[test]
fn record_size_limits_and_failed_encodes_preserve_output() {
    assert_eq!(encoded_record_len(0, 0), Ok(HEADER_LEN));
    assert_eq!(encoded_record_len(3, 3), Ok(HEADER_LEN + 3));
    assert_eq!(
        encoded_record_len(usize::MAX, usize::MAX),
        Err(StorageError::Limit)
    );
    assert!(encoded_record_len(MAX_PAYLOAD + 1, usize::MAX).is_err());
    for capacity in 0..HEADER_LEN + 3 {
        let mut output = [0xcc; 32];
        assert!(encode_record(1, b"abc", &mut output[..capacity], 3).is_err());
        assert_eq!(output, [0xcc; 32]);
    }
    let mut output = [0xcc; 32];
    assert!(encode_record(0, b"abc", &mut output, 3).is_err());
    assert!(encode_record(1, b"abc", &mut output, 2).is_err());
    assert_eq!(output, [0xcc; 32]);
    let size = encode_record(1, b"", &mut output, 0).unwrap();
    assert_eq!(decode_record(&output[..size], 1, 0).unwrap().payload(), b"");
}

#[test]
fn storage_diagnostics_do_not_preserve_os_paths_or_payloads() {
    let error = StorageError::from(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "SECRET-PATH",
    ));
    assert_eq!(
        error,
        StorageError::Io(std::io::ErrorKind::PermissionDenied)
    );
    assert!(!error.to_string().contains("SECRET-PATH"));
}
