//! Known-answer and misuse tests for the M09 symmetric adapters.
//!
//! Vectors are published reference vectors (FIPS 180-4, RFC 3174, RFC 4231,
//! RFC 5869, NIST SP 800-38A, RFC 8439) and the SipHash reference construction.
//! No production keys, identities or captured traffic are used.

use ghosts_i2p_crypto::symmetric::{aes, chacha, hash, kdf, mac, nonce, siphash};

fn hex(input: &str) -> Vec<u8> {
    let cleaned: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    assert!(cleaned.len().is_multiple_of(2), "odd-length hex literal");
    (0..cleaned.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&cleaned[i..i + 2], 16).expect("valid hex"))
        .collect()
}

fn arr<const N: usize>(input: &str) -> [u8; N] {
    let bytes = hex(input);
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    out
}

#[test]
fn sha_known_answers() {
    assert_eq!(
        hash::sha1(b""),
        arr::<20>("da39a3ee5e6b4b0d3255bfef95601890afd80709")
    );
    assert_eq!(
        hash::sha1(b"abc"),
        arr::<20>("a9993e364706816aba3e25717850c26c9cd0d89d")
    );
    assert_eq!(
        hash::sha256(b""),
        arr::<32>("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    );
    assert_eq!(
        hash::sha256(b"abc"),
        arr::<32>("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
    assert_eq!(
        hash::sha512(b"abc"),
        arr::<64>(
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        )
    );
}

#[test]
fn sha256_multi_block_and_streaming_agree() {
    let mut data = Vec::new();
    for i in 0..1000u32 {
        data.extend_from_slice(&i.to_le_bytes());
    }
    let one_shot = hash::sha256(&data);

    let mut hasher = hash::Sha256Hasher::new();
    for chunk in data.chunks(7) {
        hasher.update(chunk);
    }
    assert_eq!(hasher.finalize(), one_shot);

    let (left, right) = data.split_at(123);
    assert_eq!(hash::sha256_parts(&[left, right]), one_shot);
}

#[test]
fn hmac_sha256_rfc4231() {
    // Test case 1.
    assert_eq!(
        mac::hmac_sha256(&[0x0b; 20], b"Hi There"),
        arr::<32>("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
    );
    // Test case 2.
    assert_eq!(
        mac::hmac_sha256(b"Jefe", b"what do ya want for nothing?"),
        arr::<32>("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
    );
    // Test case 3.
    assert_eq!(
        mac::hmac_sha256(&[0xaa; 20], &[0xdd; 50]),
        arr::<32>("773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe")
    );
    // Test case 4.
    assert_eq!(
        mac::hmac_sha256(
            &hex("0102030405060708090a0b0c0d0e0f10111213141516171819"),
            &[0xcd; 50]
        ),
        arr::<32>("82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b")
    );
}

#[test]
fn hmac_parts_and_constant_time_verify() {
    let key = b"key material";
    let tag = mac::hmac_sha256_parts(key, &[b"a", b"bc"]);
    assert_eq!(tag, mac::hmac_sha256(key, b"abc"));
    assert!(mac::hmac_sha256_verify(key, b"abc", &tag));
    assert!(!mac::hmac_sha256_verify(key, b"abd", &tag));

    let mut tampered = tag;
    tampered[0] ^= 1;
    assert!(!mac::hmac_sha256_verify(key, b"abc", &tampered));
    // Wrong-length tags never verify.
    assert!(!mac::hmac_sha256_verify(key, b"abc", &tag[..31]));
}

#[test]
fn hkdf_sha256_rfc5869() {
    // Test case 1.
    let ikm = hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    let salt = hex("000102030405060708090a0b0c");
    let info = hex("f0f1f2f3f4f5f6f7f8f9");
    assert_eq!(
        kdf::hkdf_sha256_extract(&salt, &ikm),
        arr::<32>("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
    );
    let mut okm = [0u8; 42];
    kdf::hkdf_sha256(&salt, &ikm, &info, &mut okm).unwrap();
    assert_eq!(
        okm.to_vec(),
        hex(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf\
             34007208d5b887185865"
        )
    );
    let prk = kdf::hkdf_sha256_extract(&salt, &ikm);
    let mut okm2 = [0u8; 42];
    kdf::hkdf_sha256_expand(&prk, &info, &mut okm2).unwrap();
    assert_eq!(okm2, okm);

    // Test case 3: zero-length salt and info.
    let mut okm3 = [0u8; 42];
    kdf::hkdf_sha256(&[], &ikm, &[], &mut okm3).unwrap();
    assert_eq!(
        okm3.to_vec(),
        hex(
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d\
             9d201395faa4b61a96c8"
        )
    );
}

#[test]
fn hkdf_rejects_bad_lengths() {
    let mut too_long = vec![0u8; kdf::HKDF_SHA256_MAX_OUTPUT + 1];
    assert_eq!(
        kdf::hkdf_sha256(&[], &[], &[], &mut too_long),
        Err(kdf::KdfError::OutputTooLong {
            requested: kdf::HKDF_SHA256_MAX_OUTPUT + 1
        })
    );
    assert_eq!(
        kdf::hkdf_sha256_expand(&[0u8; 31], &[], &mut [0u8; 16]),
        Err(kdf::KdfError::InvalidPrkLength)
    );
}

#[test]
fn siphash_known_answer_and_reference_oracle() {
    let key: [u8; 16] = arr("000102030405060708090a0b0c0d0e0f");
    // SipHash reference: empty message with this key.
    assert_eq!(siphash::siphash24(&key, &[]), 0x726f_db47_dd0e_0e31);
    assert_eq!(
        siphash::siphash24_bytes(&key, &[]),
        arr::<8>("31 0e 0e dd 47 db 6f 72")
    );

    for len in 0..=48usize {
        let message: Vec<u8> = (0..len).map(|i| i as u8).collect();
        assert_eq!(
            siphash::siphash24(&key, &message),
            siphash24_reference(&key, &message),
            "64-bit mismatch at length {len}"
        );
        let expected = siphash128_reference(&key, &message);
        let mut expected_bytes = [0u8; 16];
        expected_bytes[..8].copy_from_slice(&expected.0.to_le_bytes());
        expected_bytes[8..].copy_from_slice(&expected.1.to_le_bytes());
        assert_eq!(
            siphash::siphash24_128(&key, &message),
            expected_bytes,
            "128-bit mismatch at length {len}"
        );
    }
}

#[test]
fn aes256_nist_vectors_and_block_errors() {
    let key: [u8; 32] = arr("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");

    let mut block: [u8; 16] = arr("6bc1bee22e409f96e93d7e117393172a");
    aes::aes256_ecb_encrypt(&key, &mut block);
    assert_eq!(block, arr::<16>("f3eed1bdb5d2a03c064b5a7e3db181f8"));
    aes::aes256_ecb_decrypt(&key, &mut block);
    assert_eq!(block, arr::<16>("6bc1bee22e409f96e93d7e117393172a"));

    let iv: [u8; 16] = arr("f58c4c04d6e5f1ba779eabfb5f7bfbd6");
    let mut data: Vec<u8> = arr::<16>("ae2d8a571e03ac9c9eb76fac45af8e51").to_vec();
    aes::aes256_cbc_encrypt(&key, &iv, &mut data).unwrap();
    assert_eq!(data, arr::<16>("9cfc4e967edb808d679f777bc6702c7d"));
    aes::aes256_cbc_decrypt(&key, &iv, &mut data).unwrap();
    assert_eq!(data, arr::<16>("ae2d8a571e03ac9c9eb76fac45af8e51"));

    let mut partial = vec![0u8; 17];
    assert_eq!(
        aes::aes256_cbc_encrypt(&key, &iv, &mut partial),
        Err(aes::BlockLengthError { length: 17 })
    );
    assert!(aes::aes256_cbc_decrypt(&key, &iv, &mut partial).is_err());
}

#[test]
fn aes_multiblock_roundtrip_and_pkcs7() {
    let key = [0x42u8; 32];
    let iv = [0x24u8; 16];
    for blocks in 1..=8usize {
        let plaintext: Vec<u8> = (0..blocks * 16).map(|i| i as u8).collect();
        let mut buffer = plaintext.clone();
        aes::aes256_cbc_encrypt(&key, &iv, &mut buffer).unwrap();
        assert_ne!(buffer, plaintext);
        aes::aes256_cbc_decrypt(&key, &iv, &mut buffer).unwrap();
        assert_eq!(buffer, plaintext);
    }

    for len in 0..=32usize {
        let data: Vec<u8> = (0..len).map(|i| i as u8).collect();
        let padded = aes::pkcs7_pad(&data);
        assert!(padded.len().is_multiple_of(16));
        assert!(padded.len() > len);
        assert_eq!(aes::pkcs7_unpad(&padded).unwrap(), data.as_slice());
    }
    assert_eq!(aes::pkcs7_unpad(&[]), Err(aes::PaddingError));
    assert_eq!(aes::pkcs7_unpad(&[0u8; 16]), Err(aes::PaddingError));
    assert_eq!(
        aes::pkcs7_unpad(&[1, 2, 3, 4, 5, 6, 7, 2]),
        Err(aes::PaddingError)
    );
}

#[test]
fn chacha20poly1305_rfc8439() {
    let key: [u8; 32] = arr("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    let nonce: [u8; 12] = arr("070000004041424344454647");
    let aad = hex("50515253c0c1c2c3c4c5c6c7");
    let plaintext =
        b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let expected_ciphertext = hex(
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
         3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36\
         92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
         3ff4def08e4b7a9de576d26586cec64b6116",
    );
    let expected_tag: [u8; 16] = arr("1ae10b594f09e26a7e902ecbd0600691");

    let sealed = chacha::aead_encrypt(&key, &nonce, &aad, plaintext).unwrap();
    assert_eq!(&sealed[..plaintext.len()], expected_ciphertext.as_slice());
    assert_eq!(&sealed[plaintext.len()..], &expected_tag[..]);

    let opened = chacha::aead_decrypt(&key, &nonce, &aad, &sealed).unwrap();
    assert_eq!(opened, plaintext);

    // ChaCha20-Poly1305 encrypts with block counter 1, so the raw stream must match.
    let mut raw = plaintext.to_vec();
    chacha::chacha20_xor_with_counter(&key, 1, &nonce, &mut raw);
    assert_eq!(raw, expected_ciphertext);

    let mut iv = [0u8; 16];
    iv[0] = 1;
    iv[4..].copy_from_slice(&nonce);
    let mut raw_iv = plaintext.to_vec();
    chacha::chacha20_xor_iv(&key, &iv, &mut raw_iv);
    assert_eq!(raw_iv, expected_ciphertext);
}

#[test]
fn chacha20poly1305_rejects_misuse() {
    let key = [7u8; 32];
    let nonce = [9u8; 12];
    let sealed = chacha::aead_encrypt(&key, &nonce, b"header", b"payload").unwrap();
    assert_eq!(
        chacha::aead_decrypt(&key, &nonce, b"header", &sealed).unwrap(),
        b"payload"
    );

    // Wrong AAD and wrong tag are rejected.
    assert_eq!(
        chacha::aead_decrypt(&key, &nonce, b"other!", &sealed),
        Err(chacha::AeadError::InvalidTag)
    );
    let mut tampered = sealed.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x80;
    assert_eq!(
        chacha::aead_decrypt(&key, &nonce, b"header", &tampered),
        Err(chacha::AeadError::InvalidTag)
    );
    // Short input is rejected before any AEAD work.
    assert_eq!(
        chacha::aead_decrypt(&key, &nonce, b"header", &[0u8; 15]),
        Err(chacha::AeadError::TooShort)
    );

    // In-place variants agree with the Vec variants.
    let mut buffer = b"payload".to_vec();
    chacha::aead_encrypt_in_place(&key, &nonce, b"header", &mut buffer).unwrap();
    assert_eq!(buffer, sealed);
    chacha::aead_decrypt_in_place(&key, &nonce, b"header", &mut buffer).unwrap();
    assert_eq!(buffer, b"payload");
}

#[test]
fn noise_nonce_counter_terminates() {
    assert_eq!(nonce::noise_nonce(0), [0u8; 12]);
    assert_eq!(nonce::noise_nonce(1), [0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]);

    let mut counter = nonce::NonceCounter::new();
    assert_eq!(counter.value(), 0);
    assert_eq!(counter.next_nonce(), Some([0u8; 12]));
    assert_eq!(counter.value(), 1);

    let mut near_end = nonce::NonceCounter::starting_at(u64::MAX - 1);
    assert!(near_end.next_nonce().is_some());
    assert_eq!(near_end.next_nonce(), None);
    assert_eq!(near_end.next_nonce(), None);
}

// --- independent reference implementations used only as test oracles ---

fn round(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
    *v0 = v0.wrapping_add(*v1);
    *v1 = v1.rotate_left(13);
    *v1 ^= *v0;
    *v0 = v0.rotate_left(32);
    *v2 = v2.wrapping_add(*v3);
    *v3 = v3.rotate_left(16);
    *v3 ^= *v2;
    *v0 = v0.wrapping_add(*v3);
    *v3 = v3.rotate_left(21);
    *v3 ^= *v0;
    *v2 = v2.wrapping_add(*v1);
    *v1 = v1.rotate_left(17);
    *v1 ^= *v2;
    *v2 = v2.rotate_left(32);
}

fn key_words(key: &[u8; 16]) -> (u64, u64) {
    let mut lo = [0u8; 8];
    let mut hi = [0u8; 8];
    lo.copy_from_slice(&key[..8]);
    hi.copy_from_slice(&key[8..]);
    (u64::from_le_bytes(lo), u64::from_le_bytes(hi))
}

fn absorb(message: &[u8], v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
    let mut b = (message.len() as u64) << 56;
    let (chunks, remainder) = message.as_chunks::<8>();
    for chunk in chunks {
        let word = u64::from_le_bytes(*chunk);
        *v3 ^= word;
        round(v0, v1, v2, v3);
        round(v0, v1, v2, v3);
        *v0 ^= word;
    }
    for (i, &byte) in remainder.iter().enumerate() {
        b |= u64::from(byte) << (8 * i);
    }
    *v3 ^= b;
    round(v0, v1, v2, v3);
    round(v0, v1, v2, v3);
    *v0 ^= b;
}

fn siphash24_reference(key: &[u8; 16], message: &[u8]) -> u64 {
    let (k0, k1) = key_words(key);
    let mut v0 = 0x736f6d6570736575u64 ^ k0;
    let mut v1 = 0x646f72616e646f6du64 ^ k1;
    let mut v2 = 0x6c7967656e657261u64 ^ k0;
    let mut v3 = 0x7465646279746573u64 ^ k1;
    absorb(message, &mut v0, &mut v1, &mut v2, &mut v3);
    v2 ^= 0xff;
    for _ in 0..4 {
        round(&mut v0, &mut v1, &mut v2, &mut v3);
    }
    v0 ^ v1 ^ v2 ^ v3
}

fn siphash128_reference(key: &[u8; 16], message: &[u8]) -> (u64, u64) {
    let (k0, k1) = key_words(key);
    let mut v0 = 0x736f6d6570736575u64 ^ k0;
    let mut v1 = 0x646f72616e646f6du64 ^ k1 ^ 0xee;
    let mut v2 = 0x6c7967656e657261u64 ^ k0;
    let mut v3 = 0x7465646279746573u64 ^ k1;
    absorb(message, &mut v0, &mut v1, &mut v2, &mut v3);
    v2 ^= 0xee;
    for _ in 0..4 {
        round(&mut v0, &mut v1, &mut v2, &mut v3);
    }
    let h1 = v0 ^ v1 ^ v2 ^ v3;
    v1 ^= 0xdd;
    for _ in 0..4 {
        round(&mut v0, &mut v1, &mut v2, &mut v3);
    }
    let h2 = v0 ^ v1 ^ v2 ^ v3;
    (h1, h2)
}
