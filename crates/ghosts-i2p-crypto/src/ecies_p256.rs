//! Legacy I2P ECIES-P256 (AES-256-CBC) compatibility block.
//!
//! Mirrors pinned `ECIESEncrypt`/`ECIESDecrypt`: a 257-byte header containing
//! the ephemeral uncompressed coordinates (raw x||y) plus 192 padding bytes and
//! a trailing zero, followed by 257 bytes containing a trailing zero and one
//! AES-256-CBC block of the packed 222-byte payload. The AES key is
//! `SHA256(shared_x)` and the IV is the first 16 bytes of the big-endian
//! `shared_y` coordinate. This is legacy compatibility without authenticated
//! encryption; the packed SHA-256 check is not a MAC.
use crate::{
    ecdsa::P256PrivateKey,
    modern::rng::{fill_random, random_array},
    symmetric::{
        aes::{aes256_cbc_decrypt, aes256_cbc_encrypt},
        hash::sha256,
    },
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const PRIVATE_KEY_LEN: usize = 32;
pub const PUBLIC_KEY_LEN: usize = 64;
pub const LEGACY_KEY_FILE_LEN: usize = 256;
pub const DATA_LEN: usize = 222;
pub const PACKED_LEN: usize = 255;
pub const CIPHERTEXT_LEN: usize = 514;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Length,
    Padding,
    Element,
    InvalidBlock,
    Entropy,
    Key,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ecies-p256: {self:?}")
    }
}
impl std::error::Error for Error {}
impl From<crate::ecdsa::Error> for Error {
    fn from(_: crate::ecdsa::Error) -> Self {
        Self::Key
    }
}

fn parse_public_key_bytes(bytes: &[u8]) -> Result<crate::ecdsa::P256PublicKey, Error> {
    if bytes.len() != PUBLIC_KEY_LEN && bytes.len() != LEGACY_KEY_FILE_LEN {
        return Err(Error::Length);
    }
    crate::ecdsa::P256PublicKey::from_raw_xy(&bytes[..PUBLIC_KEY_LEN]).map_err(|_| Error::Element)
}

fn parse_private_key_bytes(bytes: &[u8]) -> Result<P256PrivateKey, Error> {
    if bytes.len() != PRIVATE_KEY_LEN && bytes.len() != LEGACY_KEY_FILE_LEN {
        return Err(Error::Length);
    }
    P256PrivateKey::from_scalar_bytes(&bytes[..PRIVATE_KEY_LEN]).map_err(|_| Error::Key)
}

/// Pack the legacy 222-byte data block with the ECIES-P256 FF markers.
pub fn pack(data: &[u8; DATA_LEN]) -> Zeroizing<[u8; PACKED_LEN]> {
    let mut out = Zeroizing::new([0u8; PACKED_LEN]);
    out[0] = 0xff;
    out[1..33].copy_from_slice(&sha256(&data[..]));
    out[33..].copy_from_slice(&data[..]);
    out
}

/// Validate a 514-byte ECIES-P256 ciphertext header without decrypting it.
pub fn validate_ciphertext(bytes: &[u8; CIPHERTEXT_LEN]) -> Result<(), Error> {
    if bytes[0] != 0 || bytes[257] != 0 {
        return Err(Error::Padding);
    }
    parse_public_key_bytes(&bytes[1..65])?;
    Ok(())
}

fn cbc_key_iv(shared_x: &[u8; 32], shared_y: &[u8; 32]) -> ([u8; 32], [u8; 16]) {
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&shared_y[..16]);
    (sha256(shared_x), iv)
}

/// Deterministic fixture helper: uses the supplied ephemeral scalar and zero
/// header padding. Production encryption uses [`encrypt`] with OS entropy.
pub fn encrypt_with_k(
    public_key: &[u8],
    data: &Zeroizing<[u8; DATA_LEN]>,
    ephemeral_scalar: &[u8; PRIVATE_KEY_LEN],
) -> Result<Zeroizing<[u8; CIPHERTEXT_LEN]>, Error> {
    let public = parse_public_key_bytes(public_key)?;
    let ephemeral = parse_private_key_bytes(ephemeral_scalar)?;
    let ephemeral_sec1 = ephemeral.public_key_sec1();
    let (shared_x, shared_y) = ephemeral.diffie_hellman_xy(&public)?;
    let (key, iv) = cbc_key_iv(&shared_x, &shared_y);
    let mut packed = [0u8; 256];
    packed[0] = 0xff;
    packed[1..33].copy_from_slice(&sha256(&data[..]));
    packed[33..255].copy_from_slice(&data[..]);
    packed[255] = 0xff;
    aes256_cbc_encrypt(&key, &iv, &mut packed).map_err(|_| Error::Length)?;
    let mut out = Zeroizing::new([0u8; CIPHERTEXT_LEN]);
    out[0] = 0;
    out[1..33].copy_from_slice(&ephemeral_sec1[1..33]);
    out[33..65].copy_from_slice(&ephemeral_sec1[33..65]);
    out[65..257].fill(0);
    out[257] = 0;
    out[258..].copy_from_slice(&packed);
    Ok(out)
}

/// Encrypt one 222-byte legacy block with a fresh OS-random ephemeral scalar
/// and random header padding.
pub fn encrypt(
    public_key: &[u8],
    data: &Zeroizing<[u8; DATA_LEN]>,
) -> Result<Zeroizing<[u8; CIPHERTEXT_LEN]>, Error> {
    let public = parse_public_key_bytes(public_key)?;
    let mut scalar = Zeroizing::new([0u8; PRIVATE_KEY_LEN]);
    for _ in 0..64 {
        fill_random(&mut *scalar).map_err(|_| Error::Entropy)?;
        if P256PrivateKey::from_scalar_bytes(&*scalar).is_ok() {
            break;
        }
    }
    let ephemeral = P256PrivateKey::from_scalar_bytes(&*scalar).map_err(|_| Error::Entropy)?;
    let ephemeral_sec1 = ephemeral.public_key_sec1();
    let (shared_x, shared_y) = ephemeral.diffie_hellman_xy(&public)?;
    let (key, iv) = cbc_key_iv(&shared_x, &shared_y);
    let mut packed = [0u8; 256];
    packed[0] = 0xff;
    packed[1..33].copy_from_slice(&sha256(&data[..]));
    packed[33..255].copy_from_slice(&data[..]);
    packed[255] = 0xff;
    aes256_cbc_encrypt(&key, &iv, &mut packed).map_err(|_| Error::Length)?;
    let mut out = Zeroizing::new([0u8; CIPHERTEXT_LEN]);
    out[0] = 0;
    out[1..33].copy_from_slice(&ephemeral_sec1[1..33]);
    out[33..65].copy_from_slice(&ephemeral_sec1[33..65]);
    fill_random(&mut out[65..257]).map_err(|_| Error::Entropy)?;
    out[257] = 0;
    out[258..].copy_from_slice(&packed);
    Ok(out)
}

/// Decrypt one legacy ECIES-P256 block and verify its packed payload digest.
pub fn decrypt(
    private_key: &[u8],
    encrypted: &[u8; CIPHERTEXT_LEN],
) -> Result<Zeroizing<[u8; DATA_LEN]>, Error> {
    let private = parse_private_key_bytes(private_key)?;
    validate_ciphertext(encrypted)?;
    let ephemeral_public = parse_public_key_bytes(&encrypted[1..65])?;
    let (shared_x, shared_y) = private.diffie_hellman_xy(&ephemeral_public)?;
    let (key, iv) = cbc_key_iv(&shared_x, &shared_y);
    let mut packed = Zeroizing::new([0u8; 256]);
    packed.copy_from_slice(&encrypted[258..]);
    aes256_cbc_decrypt(&key, &iv, &mut *packed).map_err(|_| Error::Length)?;
    let digest = Zeroizing::new(sha256(&packed[33..255]));
    let marker_ok = !packed[0].ct_eq(&0);
    let digest_ok = digest[..].ct_eq(&packed[1..33]);
    if !bool::from(marker_ok & digest_ok) {
        return Err(Error::InvalidBlock);
    }
    let mut data = Zeroizing::new([0u8; DATA_LEN]);
    data.copy_from_slice(&packed[33..255]);
    Ok(data)
}

/// Generate an I2P raw private scalar/public key pair.
pub fn generate_keypair() -> Result<(Zeroizing<[u8; PRIVATE_KEY_LEN]>, [u8; PUBLIC_KEY_LEN]), Error>
{
    let private = P256PrivateKey::generate().map_err(|_| Error::Entropy)?;
    let public = private.public_key_sec1();
    let mut raw_public = [0u8; PUBLIC_KEY_LEN];
    raw_public.copy_from_slice(&public[1..]);
    Ok((private.scalar_bytes(), raw_public))
}

/// Generate legacy 256-byte padded key-file records: the scalar/public point
/// occupies the prefix and unused legacy padding is filled from OS entropy.
pub fn generate_legacy_keypair() -> Result<
    (
        Zeroizing<[u8; LEGACY_KEY_FILE_LEN]>,
        [u8; LEGACY_KEY_FILE_LEN],
    ),
    Error,
> {
    let (private, public) = generate_keypair()?;
    let mut private_file = Zeroizing::new([0u8; LEGACY_KEY_FILE_LEN]);
    private_file[..PRIVATE_KEY_LEN].copy_from_slice(&*private);
    fill_random(&mut private_file[PRIVATE_KEY_LEN..]).map_err(|_| Error::Entropy)?;
    let mut public_file = [0u8; LEGACY_KEY_FILE_LEN];
    public_file[..PUBLIC_KEY_LEN].copy_from_slice(&public);
    // Use independent randomness rather than a deterministic fill.
    let padding: [u8; LEGACY_KEY_FILE_LEN - PUBLIC_KEY_LEN] =
        random_array().map_err(|_| Error::Entropy)?;
    public_file[PUBLIC_KEY_LEN..].copy_from_slice(&padding);
    Ok((private_file, public_file))
}
