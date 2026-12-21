//! AES-256 block, ECB and CBC adapters with **no automatic padding**, matching
//! i2pd's `CBCEncryption`/`ECBEncryption` (which disable EVP padding).
//!
//! Padding is an explicit, separate step so callers choose the I2P padding
//! convention for their context. [`pkcs7_unpad`] is not constant time and must not
//! be exposed as a decryption oracle; authenticate before decrypting when the
//! protocol allows it.

use aes::Aes256;
use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecryptMut, BlockEncryptMut, KeyInit, KeyIvInit};

/// AES block length in bytes.
pub const AES_BLOCK_LEN: usize = 16;
/// AES-256 key length in bytes.
pub const AES256_KEY_LEN: usize = 32;

/// A byte string that is not a whole number of AES blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockLengthError {
    /// The rejected length in bytes.
    pub length: usize,
}

impl core::fmt::Display for BlockLengthError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "length {} is not a whole number of {AES_BLOCK_LEN}-byte AES blocks",
            self.length
        )
    }
}

impl std::error::Error for BlockLengthError {}

/// Invalid PKCS#7 padding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PaddingError;

impl core::fmt::Display for PaddingError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("invalid or missing PKCS#7 padding")
    }
}

impl std::error::Error for PaddingError {}

/// Encrypts one block with AES-256 in ECB mode.
pub fn aes256_ecb_encrypt(key: &[u8; AES256_KEY_LEN], block: &mut [u8; AES_BLOCK_LEN]) {
    let mut cipher = ecb::Encryptor::<Aes256>::new(GenericArray::from_slice(key));
    cipher.encrypt_block_mut(GenericArray::from_mut_slice(block));
}

/// Decrypts one block with AES-256 in ECB mode.
pub fn aes256_ecb_decrypt(key: &[u8; AES256_KEY_LEN], block: &mut [u8; AES_BLOCK_LEN]) {
    let mut cipher = ecb::Decryptor::<Aes256>::new(GenericArray::from_slice(key));
    cipher.decrypt_block_mut(GenericArray::from_mut_slice(block));
}

/// Encrypts `data` in place with AES-256-CBC; `data` must be whole blocks.
pub fn aes256_cbc_encrypt(
    key: &[u8; AES256_KEY_LEN],
    iv: &[u8; AES_BLOCK_LEN],
    data: &mut [u8],
) -> Result<(), BlockLengthError> {
    if !data.len().is_multiple_of(AES_BLOCK_LEN) {
        return Err(BlockLengthError { length: data.len() });
    }
    let mut cipher =
        cbc::Encryptor::<Aes256>::new(GenericArray::from_slice(key), GenericArray::from_slice(iv));
    for block in data.as_chunks_mut::<AES_BLOCK_LEN>().0 {
        cipher.encrypt_block_mut(GenericArray::from_mut_slice(block));
    }
    Ok(())
}

/// Decrypts `data` in place with AES-256-CBC; `data` must be whole blocks.
pub fn aes256_cbc_decrypt(
    key: &[u8; AES256_KEY_LEN],
    iv: &[u8; AES_BLOCK_LEN],
    data: &mut [u8],
) -> Result<(), BlockLengthError> {
    if !data.len().is_multiple_of(AES_BLOCK_LEN) {
        return Err(BlockLengthError { length: data.len() });
    }
    let mut cipher =
        cbc::Decryptor::<Aes256>::new(GenericArray::from_slice(key), GenericArray::from_slice(iv));
    for block in data.as_chunks_mut::<AES_BLOCK_LEN>().0 {
        cipher.decrypt_block_mut(GenericArray::from_mut_slice(block));
    }
    Ok(())
}

/// Applies PKCS#7 padding, always adding 1..=16 bytes.
#[must_use]
pub fn pkcs7_pad(data: &[u8]) -> Vec<u8> {
    let pad = AES_BLOCK_LEN - (data.len() % AES_BLOCK_LEN);
    let mut out = data.to_vec();
    out.resize(data.len() + pad, pad as u8);
    out
}

/// Removes and validates PKCS#7 padding. **Not constant time.**
pub fn pkcs7_unpad(data: &[u8]) -> Result<&[u8], PaddingError> {
    let pad = usize::from(*data.last().ok_or(PaddingError)?);
    if pad == 0 || pad > AES_BLOCK_LEN || pad > data.len() {
        return Err(PaddingError);
    }
    let (body, tail) = data.split_at(data.len() - pad);
    if tail.iter().any(|&byte| usize::from(byte) != pad) {
        return Err(PaddingError);
    }
    Ok(body)
}
