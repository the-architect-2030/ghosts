//! I2P Noise handshake transcript (M09 slice 3).
//!
//! Implements the Noise `SymmetricState`: hash chaining, key chaining, AEAD with
//! the handshake hash as associated data, and `Split`. This is the transcript
//! machinery only; Diffie-Hellman and full message patterns arrive with M10+.
//!
//! The four I2P protocol initializers reproduce the exact pinned i2pd constants.
//! i2pd bakes "`InitializeSymmetric` then `MixHash(prologue)`" into a per-protocol
//! `hh` constant and applies `MixHash(responder_static)` in `Init`; this module
//! performs the same steps from the protocol name so the derivation is auditable.
//! The empty prologue matches the pinned baseline.

use crate::ml_kem::MlKemVariant;
use zeroize::Zeroize;

use crate::symmetric::{chacha, hash, kdf, nonce};

/// Noise hash length in bytes.
pub const NOISE_HASHLEN: usize = 32;
/// Noise AEAD tag length in bytes.
pub const NOISE_TAGLEN: usize = 16;

/// Noise transcript failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoiseError {
    /// AEAD authentication failed.
    InvalidTag,
    /// The nonce counter is exhausted; the channel must be rekeyed.
    NonceExhausted,
}

impl core::fmt::Display for NoiseError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let message = match self {
            Self::InvalidTag => "noise AEAD tag did not verify",
            Self::NonceExhausted => "noise nonce counter exhausted; rekey required",
        };
        f.write_str(message)
    }
}

impl std::error::Error for NoiseError {}

/// A Noise `SymmetricState`: `ck`, `h`, optional `k` and the nonce counter.
pub struct SymmetricState {
    ck: [u8; NOISE_HASHLEN],
    h: [u8; NOISE_HASHLEN],
    k: [u8; NOISE_HASHLEN],
    n: u64,
    has_key: bool,
}

impl Clone for SymmetricState {
    fn clone(&self) -> Self {
        Self {
            ck: self.ck,
            h: self.h,
            k: self.k,
            n: self.n,
            has_key: self.has_key,
        }
    }
}

impl Drop for SymmetricState {
    fn drop(&mut self) {
        self.ck.zeroize();
        self.k.zeroize();
        self.h.zeroize();
    }
}

impl SymmetricState {
    /// `InitializeSymmetric(protocol_name)`.
    #[must_use]
    pub fn initialize_symmetric(protocol_name: &[u8]) -> Self {
        let handshake_hash = if protocol_name.len() <= NOISE_HASHLEN {
            let mut h = [0u8; NOISE_HASHLEN];
            h[..protocol_name.len()].copy_from_slice(protocol_name);
            h
        } else {
            hash::sha256(protocol_name)
        };
        Self {
            ck: handshake_hash,
            h: handshake_hash,
            k: [0u8; NOISE_HASHLEN],
            n: 0,
            has_key: false,
        }
    }

    /// `MixHash(data)`: `h = HASH(h || data)`.
    pub fn mix_hash(&mut self, data: &[u8]) {
        self.h = hash::sha256_parts(&[&self.h, data]);
    }

    /// `MixKey(ikm)`: `ck, k = HKDF(ck, ikm)`, resetting the nonce.
    pub fn mix_key(&mut self, ikm: &[u8]) {
        let mut out = [0u8; 2 * NOISE_HASHLEN];
        kdf::hkdf_sha256_noise(&self.ck, ikm, &mut out)
            .expect("a 64-byte noise HKDF output is within limits");
        self.ck.copy_from_slice(&out[..NOISE_HASHLEN]);
        self.k.copy_from_slice(&out[NOISE_HASHLEN..]);
        self.has_key = true;
        self.n = 0;
        out.zeroize();
    }

    /// `MixKeyAndHash(ikm)`: `ck, temp_h, temp_k = HKDF(ck, ikm)`.
    pub fn mix_key_and_hash(&mut self, ikm: &[u8]) {
        let mut out = [0u8; 3 * NOISE_HASHLEN];
        kdf::hkdf_sha256_noise(&self.ck, ikm, &mut out)
            .expect("a 96-byte noise HKDF output is within limits");
        self.ck.copy_from_slice(&out[..NOISE_HASHLEN]);
        self.mix_hash(&out[NOISE_HASHLEN..2 * NOISE_HASHLEN]);
        self.k.copy_from_slice(&out[2 * NOISE_HASHLEN..]);
        self.has_key = true;
        self.n = 0;
        out.zeroize();
    }

    /// `EncryptAndHash(plaintext)`. Returns `plaintext` unchanged (and mixes it
    /// into `h`) while no key has been mixed in.
    pub fn encrypt_and_hash(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, NoiseError> {
        if !self.has_key {
            self.mix_hash(plaintext);
            return Ok(plaintext.to_vec());
        }
        let nonce = self.next_nonce()?;
        let ciphertext = chacha::aead_encrypt(&self.k, &nonce, &self.h, plaintext)
            .map_err(|_| NoiseError::InvalidTag)?;
        self.mix_hash(&ciphertext);
        Ok(ciphertext)
    }

    /// `DecryptAndHash(ciphertext)`. Returns `ciphertext` unchanged (and mixes it
    /// into `h`) while no key has been mixed in.
    pub fn decrypt_and_hash(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, NoiseError> {
        if !self.has_key {
            self.mix_hash(ciphertext);
            return Ok(ciphertext.to_vec());
        }
        let nonce = self.next_nonce()?;
        let plaintext = chacha::aead_decrypt(&self.k, &nonce, &self.h, ciphertext)
            .map_err(|_| NoiseError::InvalidTag)?;
        self.mix_hash(ciphertext);
        Ok(plaintext)
    }

    /// `Split()` into the two transport keys.
    #[must_use]
    pub fn split(&self) -> ([u8; NOISE_HASHLEN], [u8; NOISE_HASHLEN]) {
        let mut out = [0u8; 2 * NOISE_HASHLEN];
        kdf::hkdf_sha256_noise(&self.ck, &[], &mut out)
            .expect("a 64-byte noise HKDF output is within limits");
        let mut first = [0u8; NOISE_HASHLEN];
        let mut second = [0u8; NOISE_HASHLEN];
        first.copy_from_slice(&out[..NOISE_HASHLEN]);
        second.copy_from_slice(&out[NOISE_HASHLEN..]);
        out.zeroize();
        (first, second)
    }

    /// Current handshake hash `h`.
    #[must_use]
    pub fn handshake_hash(&self) -> [u8; NOISE_HASHLEN] {
        self.h
    }

    /// Current chaining key `ck`.
    #[must_use]
    pub fn chaining_key(&self) -> [u8; NOISE_HASHLEN] {
        self.ck
    }

    /// Whether an AEAD key has been mixed in.
    #[must_use]
    pub fn has_key(&self) -> bool {
        self.has_key
    }

    /// Current nonce counter value.
    #[must_use]
    pub fn nonce(&self) -> u64 {
        self.n
    }

    fn next_nonce(&mut self) -> Result<[u8; nonce::AEAD_NONCE_LEN], NoiseError> {
        let current = self.n;
        self.n = current.checked_add(1).ok_or(NoiseError::NonceExhausted)?;
        Ok(nonce::noise_nonce(current))
    }
}

impl core::fmt::Debug for SymmetricState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SymmetricState")
            .field("has_key", &self.has_key)
            .field("nonce", &self.n)
            .finish_non_exhaustive()
    }
}

/// Noise_N (tunnels, router) seeded with the responder's static public key.
#[must_use]
pub fn init_noise_n(responder_static: &[u8; 32]) -> SymmetricState {
    init_with_protocol(b"Noise_N_25519_ChaChaPoly_SHA256", responder_static)
}

/// Noise_XK for NTCP2.
#[must_use]
pub fn init_noise_xk_ntcp2(responder_static: &[u8; 32]) -> SymmetricState {
    init_with_protocol(
        b"Noise_XKaesobfse+hs2+hs3_25519_ChaChaPoly_SHA256",
        responder_static,
    )
}

/// Noise_XK for SSU2.
#[must_use]
pub fn init_noise_xk_ssu2(responder_static: &[u8; 32]) -> SymmetricState {
    init_with_protocol(
        b"Noise_XKchaobfse+hs1+hs2+hs3_25519_ChaChaPoly_SHA256",
        responder_static,
    )
}

/// Noise_IK for ECIES-X25519 ratchets.
#[must_use]
pub fn init_noise_ik_ratchet(responder_static: &[u8; 32]) -> SymmetricState {
    init_with_protocol(
        b"Noise_IKelg2+hs2_25519_ChaChaPoly_SHA256",
        responder_static,
    )
}

fn init_with_protocol(protocol_name: &[u8], responder_static: &[u8; 32]) -> SymmetricState {
    let mut state = SymmetricState::initialize_symmetric(protocol_name);
    state.mix_hash(&[]); // empty prologue, as the pinned i2pd `hh` constant encodes
    state.mix_hash(responder_static);
    state
}

fn mlkem_protocol_name(prefix: &[u8], suffix: &[u8], variant: MlKemVariant) -> Vec<u8> {
    let label = match variant {
        MlKemVariant::MlKem512 => b"MLKEM512".as_slice(),
        MlKemVariant::MlKem768 => b"MLKEM768".as_slice(),
        MlKemVariant::MlKem1024 => b"MLKEM1024".as_slice(),
    };
    let mut name = Vec::with_capacity(prefix.len() + label.len() + suffix.len());
    name.extend_from_slice(prefix);
    name.extend_from_slice(label);
    name.extend_from_slice(suffix);
    name
}

/// Post-quantum Noise_IK initializer for the ECIES-X25519+ML-KEM ratchet.
#[must_use]
pub fn init_noise_ik_ratchet_mlkem(
    variant: MlKemVariant,
    responder_static: &[u8; 32],
) -> SymmetricState {
    let name = mlkem_protocol_name(b"Noise_IKhfselg2_25519+", b"_ChaChaPoly_SHA256", variant);
    init_with_protocol(&name, responder_static)
}

/// Shorter alias for [`init_noise_ik_ratchet_mlkem`].
#[must_use]
pub fn init_noise_ik_mlkem(variant: MlKemVariant, responder_static: &[u8; 32]) -> SymmetricState {
    init_noise_ik_ratchet_mlkem(variant, responder_static)
}

/// Post-quantum Noise_XK initializer for NTCP2.
#[must_use]
pub fn init_noise_xk_ntcp2_mlkem(
    variant: MlKemVariant,
    responder_static: &[u8; 32],
) -> SymmetricState {
    let name = mlkem_protocol_name(
        b"Noise_XKhfsaesobfse+hs2+hs3_25519+",
        b"_ChaChaPoly_SHA256",
        variant,
    );
    init_with_protocol(&name, responder_static)
}

/// Post-quantum Noise_XK initializer for SSU2 (ML-KEM-512 and ML-KEM-768
/// only; ML-KEM-1024 is not part of the SSU2 version mapping).
#[must_use]
pub fn init_noise_xk_ssu2_mlkem(
    variant: MlKemVariant,
    responder_static: &[u8; 32],
) -> Option<SymmetricState> {
    if variant == MlKemVariant::MlKem1024 {
        return None;
    }
    let name = mlkem_protocol_name(
        b"Noise_XKhfschaobfse+hs1+hs2+hs3_25519+",
        b"_ChaChaPoly_SHA256",
        variant,
    );
    Some(init_with_protocol(&name, responder_static))
}
