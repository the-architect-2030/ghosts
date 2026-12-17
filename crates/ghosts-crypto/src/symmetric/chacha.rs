//! ChaCha20 stream and ChaCha20-Poly1305 AEAD adapters (RFC 8439).

use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use chacha20::{ChaCha20, Key, Nonce};
use chacha20poly1305::aead::{Aead, AeadInPlace, Payload};
use chacha20poly1305::{
    ChaCha20Poly1305, Key as AeadKey, KeyInit as AeadKeyInit, Nonce as AeadNonce,
};

/// ChaCha20 key length in bytes.
pub const CHACHA20_KEY_LEN: usize = 32;
/// RFC 8439 96-bit nonce length in bytes.
pub const CHACHA20_NONCE_LEN: usize = 12;
/// OpenSSL/i2pd 16-byte IV: 32-bit little-endian counter then the nonce.
pub const CHACHA20_IV_LEN: usize = 16;
/// Poly1305 tag length in bytes.
pub const POLY1305_TAG_LEN: usize = 16;

/// AEAD failure kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AeadError {
    /// The authentication tag did not verify.
    InvalidTag,
    /// The input was shorter than the 16-byte tag.
    TooShort,
    /// The message length was not representable by the AEAD.
    TooLong,
}

impl core::fmt::Display for AeadError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let message = match self {
            Self::InvalidTag => "chacha20-poly1305 tag did not verify",
            Self::TooShort => "input is shorter than the 16-byte poly1305 tag",
            Self::TooLong => "message length is too large for chacha20-poly1305",
        };
        f.write_str(message)
    }
}

impl std::error::Error for AeadError {}

/// XORs the ChaCha20 keystream with `data` in place, counter starting at 0.
pub fn chacha20_xor(
    key: &[u8; CHACHA20_KEY_LEN],
    nonce: &[u8; CHACHA20_NONCE_LEN],
    data: &mut [u8],
) {
    let mut cipher = ChaCha20::new(Key::from_slice(key), Nonce::from_slice(nonce));
    cipher.apply_keystream(data);
}

/// XORs the ChaCha20 keystream with `data` starting at 64-bit block `counter`.
pub fn chacha20_xor_with_counter(
    key: &[u8; CHACHA20_KEY_LEN],
    counter: u32,
    nonce: &[u8; CHACHA20_NONCE_LEN],
    data: &mut [u8],
) {
    let mut cipher = ChaCha20::new(Key::from_slice(key), Nonce::from_slice(nonce));
    if counter != 0 {
        cipher.seek(u64::from(counter) * 64);
    }
    cipher.apply_keystream(data);
}

/// XORs with the OpenSSL/i2pd 16-byte IV layout (counter then 12-byte nonce).
pub fn chacha20_xor_iv(key: &[u8; CHACHA20_KEY_LEN], iv: &[u8; CHACHA20_IV_LEN], data: &mut [u8]) {
    let mut counter = [0u8; 4];
    counter.copy_from_slice(&iv[..4]);
    let mut nonce = [0u8; CHACHA20_NONCE_LEN];
    nonce.copy_from_slice(&iv[4..]);
    chacha20_xor_with_counter(key, u32::from_le_bytes(counter), &nonce, data);
}

/// Encrypts with ChaCha20-Poly1305, returning `ciphertext || tag`.
pub fn aead_encrypt(
    key: &[u8; CHACHA20_KEY_LEN],
    nonce: &[u8; CHACHA20_NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, AeadError> {
    let cipher = ChaCha20Poly1305::new(AeadKey::from_slice(key));
    cipher
        .encrypt(
            AeadNonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| AeadError::TooLong)
}

/// Decrypts `ciphertext || tag` with ChaCha20-Poly1305.
pub fn aead_decrypt(
    key: &[u8; CHACHA20_KEY_LEN],
    nonce: &[u8; CHACHA20_NONCE_LEN],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Result<Vec<u8>, AeadError> {
    if ciphertext_and_tag.len() < POLY1305_TAG_LEN {
        return Err(AeadError::TooShort);
    }
    let cipher = ChaCha20Poly1305::new(AeadKey::from_slice(key));
    cipher
        .decrypt(
            AeadNonce::from_slice(nonce),
            Payload {
                msg: ciphertext_and_tag,
                aad,
            },
        )
        .map_err(|_| AeadError::InvalidTag)
}

/// Encrypts in place, appending the tag to `buffer`.
pub fn aead_encrypt_in_place(
    key: &[u8; CHACHA20_KEY_LEN],
    nonce: &[u8; CHACHA20_NONCE_LEN],
    aad: &[u8],
    buffer: &mut Vec<u8>,
) -> Result<(), AeadError> {
    let cipher = ChaCha20Poly1305::new(AeadKey::from_slice(key));
    cipher
        .encrypt_in_place(AeadNonce::from_slice(nonce), aad, buffer)
        .map_err(|_| AeadError::TooLong)
}

/// Decrypts and truncates `buffer` in place.
pub fn aead_decrypt_in_place(
    key: &[u8; CHACHA20_KEY_LEN],
    nonce: &[u8; CHACHA20_NONCE_LEN],
    aad: &[u8],
    buffer: &mut Vec<u8>,
) -> Result<(), AeadError> {
    if buffer.len() < POLY1305_TAG_LEN {
        return Err(AeadError::TooShort);
    }
    let cipher = ChaCha20Poly1305::new(AeadKey::from_slice(key));
    cipher
        .decrypt_in_place(AeadNonce::from_slice(nonce), aad, buffer)
        .map_err(|_| AeadError::InvalidTag)
}
