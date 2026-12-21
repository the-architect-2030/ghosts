//! Pure-Rust FIPS 203 ML-KEM (512/768/1024) for post-quantum I2P features.
//!
//! # What this module does
//!
//! ML-KEM (formerly Kyber) is a key-encapsulation mechanism: a sender uses a
//! peer's public key to produce a ciphertext and a 32-byte shared secret, and
//! the peer uses its private key to recover the same secret. Ghosts-I2P uses it as
//! the post-quantum half of hybrid identities and Noise handshakes.
//!
//! # Design and formats
//!
//! The implementation follows FIPS 203 exactly: NTT polynomial arithmetic over
//! the ordinary modular ring, SHA-3/SHAKE from the locked `sha3` crate, matrix
//! and secret sampling, compression, deterministic seed key generation,
//! encapsulation, decapsulation with implicit rejection (`J(z || ciphertext)`),
//! and canonical public-key modulus validation. Parameter sets and byte sizes
//! are exposed by [`MlKemVariant`].
//!
//! Production entry points use OS entropy only. Deterministic seed and
//! encapsulation entry points exist for known-answer tests and interoperability
//! vectors; they must not be fed predictable bytes in live operation.
//!
//! # Security notes
//!
//! Polynomial operations are ordinary integer operations without a
//! constant-time claim, and intermediate values are not fully zeroized. Secret
//! seeds and randomness buffers use zeroizing wrappers. This is a documented
//! local side-channel residual risk, not a correctness shortcut; public and
//! private APIs still reject malformed lengths and non-canonical keys.
//!
//! # Example
//!
//! ```
//! use ghosts_i2p_crypto::ml_kem::{MlKemPrivateKey, MlKemVariant};
//!
//! // Deterministic seed shown only for a compact, offline doctest.
//! let key = MlKemPrivateKey::from_seed_bytes(MlKemVariant::MlKem768, &[7u8; 64])
//!     .expect("valid seed length");
//! let (ciphertext, shared) = key
//!     .public_key()
//!     .encapsulate_deterministic(&[9u8; 32])
//!     .expect("encapsulate");
//! let recovered = key.decapsulate(&ciphertext).expect("decapsulate");
//! assert_eq!(shared, recovered);
//! ```
use sha3::{
    Digest, Sha3_256, Sha3_512, Shake128, Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use subtle::{ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroizing;

/// Length of an ML-KEM shared secret in bytes.
pub const SHARED_SECRET_LEN: usize = 32;
/// Length of the FIPS 203 key-generation seed `d || z` in bytes.
pub const SEED_LEN: usize = 64;
const N: usize = 256;
const Q: i32 = 3329;
const Q_U16: u16 = 3329;
const INV_128: i16 = 3303;

/// FIPS 203 ML-KEM parameter set.
///
/// Larger variants add security margin at the cost of larger keys and
/// ciphertexts. I2P NTCP2 versions 3/4/5 map to 512/768/1024, SSU2 versions
/// 3/4 map to 512/768, and ratchet IK supports all three.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlKemVariant {
    /// NIST security category 1 (512-bit parameter set, `k = 2`).
    MlKem512,
    /// NIST security category 3 (768-bit parameter set, `k = 3`).
    MlKem768,
    /// NIST security category 5 (1024-bit parameter set, `k = 4`).
    MlKem1024,
}
impl MlKemVariant {
    /// Number of module-lattice rows/columns `k` (2, 3 or 4).
    pub const fn k(self) -> usize {
        match self {
            Self::MlKem512 => 2,
            Self::MlKem768 => 3,
            Self::MlKem1024 => 4,
        }
    }
    /// Secret-vector noise parameter `eta1`.
    pub const fn eta1(self) -> usize {
        match self {
            Self::MlKem512 => 3,
            Self::MlKem768 | Self::MlKem1024 => 2,
        }
    }
    /// Error-vector noise parameter `eta2` (always 2 in FIPS 203).
    pub const fn eta2(self) -> usize {
        2
    }
    /// Ciphertext vector compression width `du` in bits per coefficient.
    pub const fn du(self) -> usize {
        match self {
            Self::MlKem512 | Self::MlKem768 => 10,
            Self::MlKem1024 => 11,
        }
    }
    /// Ciphertext scalar compression width `dv` in bits per coefficient.
    pub const fn dv(self) -> usize {
        match self {
            Self::MlKem512 | Self::MlKem768 => 4,
            Self::MlKem1024 => 5,
        }
    }
    /// Encoded encapsulation-key length in bytes (`384*k + 32`).
    pub const fn public_key_len(self) -> usize {
        self.k() * 384 + 32
    }
    /// Encoded ciphertext length in bytes.
    pub const fn ciphertext_len(self) -> usize {
        self.k() * 32 * self.du() + 32 * self.dv()
    }
    /// Length of the K-PKE decryption-key portion in bytes (`384*k`).
    pub const fn secret_key_len(self) -> usize {
        self.k() * 384
    }
    /// Human-readable FIPS 203 parameter-set name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlKem512 => "ML-KEM-512",
            Self::MlKem768 => "ML-KEM-768",
            Self::MlKem1024 => "ML-KEM-1024",
        }
    }
    fn c1_len(self) -> usize {
        self.k() * 32 * self.du()
    }
}

/// Failure while importing or using an ML-KEM key/ciphertext.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlKemError {
    /// A public key or ciphertext had an unexpected length.
    Length,
    /// A public key failed the canonical modulus-coefficient check.
    PublicKey,
    /// A ciphertext had the wrong length for the selected variant.
    Ciphertext,
    /// A key-generation seed was not [`SEED_LEN`] bytes.
    Seed,
    /// The operating system did not provide usable random bytes.
    Entropy,
}
impl std::fmt::Display for MlKemError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ML-KEM: {self:?}")
    }
}
impl std::error::Error for MlKemError {}

type Poly = [i16; N];

fn add_q(a: i16, b: i16) -> i16 {
    let sum = i32::from(a) + i32::from(b);
    if sum >= Q {
        (sum - Q) as i16
    } else {
        sum as i16
    }
}
fn sub_q(a: i16, b: i16) -> i16 {
    let diff = i32::from(a) - i32::from(b);
    if diff < 0 {
        (diff + Q) as i16
    } else {
        diff as i16
    }
}
fn mul_q(a: i16, b: i16) -> i16 {
    ((i32::from(a) * i32::from(b)) % Q) as i16
}
fn pow_q(base: i16, mut exp: u32) -> i16 {
    let mut result = 1i32;
    let mut base = i32::from(base) % Q;
    while exp > 0 {
        if exp & 1 == 1 {
            result = result * base % Q;
        }
        base = base * base % Q;
        exp >>= 1;
    }
    result as i16
}
fn bitrev7(value: u32) -> u32 {
    ((value as u8).reverse_bits() >> 1) as u32
}
fn roots() -> &'static [i16; 128] {
    static ROOTS: std::sync::OnceLock<[i16; 128]> = std::sync::OnceLock::new();
    ROOTS.get_or_init(|| {
        let mut out = [0i16; 128];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = pow_q(17, bitrev7(i as u32));
        }
        out
    })
}

fn ntt(poly: &mut Poly) {
    let roots = roots();
    let mut k = 1usize;
    let mut len = 128usize;
    while len >= 2 {
        for start in (0..N).step_by(2 * len) {
            let zeta = roots[k];
            k += 1;
            for j in start..start + len {
                let t = mul_q(zeta, poly[j + len]);
                poly[j + len] = sub_q(poly[j], t);
                poly[j] = add_q(poly[j], t);
            }
        }
        len >>= 1;
    }
}

fn inv_ntt(poly: &mut Poly) {
    let roots = roots();
    let mut k = 127i32;
    let mut len = 2usize;
    while len <= 128 {
        for start in (0..N).step_by(2 * len) {
            let zeta = roots[k as usize];
            k -= 1;
            for j in start..start + len {
                let t = poly[j];
                let other = poly[j + len];
                poly[j] = add_q(t, other);
                poly[j + len] = mul_q(zeta, sub_q(other, t));
            }
        }
        len <<= 1;
    }
    for coeff in poly.iter_mut() {
        *coeff = mul_q(*coeff, INV_128);
    }
}

fn basemul_pair(a: &[i16], b: &[i16], zeta: i16) -> (i16, i16) {
    let r0 = add_q(mul_q(mul_q(a[1], b[1]), zeta), mul_q(a[0], b[0]));
    let r1 = add_q(mul_q(a[0], b[1]), mul_q(a[1], b[0]));
    (r0, r1)
}

fn poly_basemul(a: &Poly, b: &Poly) -> Poly {
    let roots = roots();
    let mut out = [0i16; N];
    for i in 0..64 {
        let zeta = roots[64 + i];
        let (r0, r1) = basemul_pair(&a[4 * i..4 * i + 2], &b[4 * i..4 * i + 2], zeta);
        out[4 * i] = r0;
        out[4 * i + 1] = r1;
        let (r2, r3) = basemul_pair(
            &a[4 * i + 2..4 * i + 4],
            &b[4 * i + 2..4 * i + 4],
            (Q as i16 - zeta) % Q as i16,
        );
        out[4 * i + 2] = r2;
        out[4 * i + 3] = r3;
    }
    out
}

fn poly_add(a: &Poly, b: &Poly) -> Poly {
    let mut out = [0i16; N];
    for i in 0..N {
        out[i] = add_q(a[i], b[i]);
    }
    out
}
fn poly_sub(a: &Poly, b: &Poly) -> Poly {
    let mut out = [0i16; N];
    for i in 0..N {
        out[i] = sub_q(a[i], b[i]);
    }
    out
}

fn sha3_256(data: &[u8]) -> [u8; 32] {
    let digest = Sha3_256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}
fn sha3_512(data: &[u8]) -> [u8; 64] {
    let digest = Sha3_512::digest(data);
    let mut out = [0u8; 64];
    out.copy_from_slice(&digest);
    out
}
fn shake256(data: &[u8], len: usize) -> Vec<u8> {
    let mut hasher = Shake256::default();
    hasher.update(data);
    let mut reader = hasher.finalize_xof();
    let mut out = vec![0u8; len];
    reader.read(&mut out);
    out
}

fn sample_ntt(rho: &[u8; 32], i: u8, j: u8) -> Poly {
    // A_hat[i][j] = SampleNTT(rho || j || i)
    let mut hasher = Shake128::default();
    hasher.update(rho);
    hasher.update(&[j, i]);
    let mut reader = hasher.finalize_xof();
    let mut block = [0u8; 168];
    let mut pos = block.len();
    let mut next3 = || {
        let mut out = [0u8; 3];
        let mut filled = 0usize;
        while filled < 3 {
            if pos >= block.len() {
                reader.read(&mut block);
                pos = 0;
            }
            let take = (3 - filled).min(block.len() - pos);
            out[filled..filled + take].copy_from_slice(&block[pos..pos + take]);
            pos += take;
            filled += take;
        }
        out
    };
    let mut poly = [0i16; N];
    let mut index = 0usize;
    while index < N {
        let bytes = next3();
        let d1 = u16::from(bytes[0]) | ((u16::from(bytes[1]) & 0x0f) << 8);
        let d2 = (u16::from(bytes[1]) >> 4) | (u16::from(bytes[2]) << 4);
        if d1 < Q_U16 {
            poly[index] = d1 as i16;
            index += 1;
        }
        if d2 < Q_U16 && index < N {
            poly[index] = d2 as i16;
            index += 1;
        }
    }
    poly
}

fn prf(seed: &[u8; 32], nonce: u8, eta: usize) -> Vec<u8> {
    let mut input = [0u8; 33];
    input[..32].copy_from_slice(seed);
    input[32] = nonce;
    shake256(&input, 64 * eta)
}

fn sample_cbd(eta: usize, bytes: &[u8]) -> Poly {
    let mut out = [0i16; N];
    let bit = |pos: usize| (bytes[pos / 8] >> (pos % 8)) & 1;
    for (i, coeff) in out.iter_mut().enumerate() {
        let mut a = 0i16;
        let mut b = 0i16;
        for j in 0..eta {
            a += i16::from(bit(2 * i * eta + j));
            b += i16::from(bit(2 * i * eta + eta + j));
        }
        let diff = i32::from(a) - i32::from(b);
        *coeff = diff.rem_euclid(Q) as i16;
    }
    out
}

fn byte_encode(coeffs: &Poly, d: usize) -> Vec<u8> {
    let mut out = vec![0u8; N * d / 8];
    let mask = if d >= 16 { u32::MAX } else { (1u32 << d) - 1 };
    let mut bit_pos = 0usize;
    for &coeff in coeffs {
        let value = u32::from(coeff as u16) & mask;
        for j in 0..d {
            if (value >> j) & 1 != 0 {
                out[bit_pos / 8] |= 1 << (bit_pos % 8);
            }
            bit_pos += 1;
        }
    }
    out
}

fn byte_decode(bytes: &[u8], d: usize) -> Result<Poly, MlKemError> {
    if bytes.len() != N * d / 8 {
        return Err(MlKemError::Length);
    }
    let mut out = [0i16; N];
    let mut bit_pos = 0usize;
    for coeff in out.iter_mut() {
        let mut value = 0u32;
        for j in 0..d {
            if (bytes[bit_pos / 8] >> (bit_pos % 8)) & 1 != 0 {
                value |= 1 << j;
            }
            bit_pos += 1;
        }
        *coeff = value as i16;
    }
    Ok(out)
}

fn compress(value: i16, d: usize) -> i16 {
    let mask = (1u32 << d) - 1;
    ((((u32::from(value as u16) << d) + (Q as u32 / 2)) / Q as u32) & mask) as i16
}
fn decompress(value: i16, d: usize) -> i16 {
    (((u32::from(value as u16) * Q as u32) + (1u32 << (d - 1))) >> d) as i16
}

fn encode_compressed(poly: &Poly, d: usize) -> Vec<u8> {
    let mut compressed = [0i16; N];
    for i in 0..N {
        compressed[i] = compress(poly[i], d);
    }
    byte_encode(&compressed, d)
}
fn decode_compressed(bytes: &[u8], d: usize) -> Result<Poly, MlKemError> {
    let decoded = byte_decode(bytes, d)?;
    let mut out = [0i16; N];
    for i in 0..N {
        out[i] = decompress(decoded[i], d);
    }
    Ok(out)
}

fn decode_message(message: &[u8; 32]) -> Poly {
    let mut out = [0i16; N];
    for (i, coeff) in out.iter_mut().enumerate() {
        let bit = (message[i / 8] >> (i % 8)) & 1;
        *coeff = if bit != 0 { decompress(1, 1) } else { 0 };
    }
    out
}
fn encode_message(poly: &Poly) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    for (i, &coeff) in poly.iter().enumerate() {
        if compress(coeff, 1) & 1 != 0 {
            out[i / 8] |= 1 << (i % 8);
        }
    }
    out
}

struct Matrix {
    rows: [[Poly; 4]; 4],
}
fn generate_matrix(variant: MlKemVariant, rho: &[u8; 32]) -> Matrix {
    let mut rows = [[[0i16; N]; 4]; 4];
    for (i, row) in rows.iter_mut().enumerate().take(variant.k()) {
        for (j, slot) in row.iter_mut().enumerate().take(variant.k()) {
            *slot = sample_ntt(rho, i as u8, j as u8);
        }
    }
    Matrix { rows }
}

fn kpke_keygen(variant: MlKemVariant, d: &[u8; 32]) -> (Vec<u8>, Zeroizing<Vec<u8>>) {
    let k = variant.k();
    let mut input = [0u8; 33];
    input[..32].copy_from_slice(d);
    input[32] = k as u8;
    let g = sha3_512(&input);
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&g[..32]);
    let mut sigma = Zeroizing::new([0u8; 32]);
    sigma.copy_from_slice(&g[32..64]);
    let matrix = generate_matrix(variant, &rho);

    let mut s = Vec::with_capacity(k);
    let mut e = Vec::with_capacity(k);
    let mut nonce = 0u8;
    for _ in 0..k {
        s.push(sample_cbd(
            variant.eta1(),
            &prf(&sigma, nonce, variant.eta1()),
        ));
        nonce += 1;
    }
    for _ in 0..k {
        e.push(sample_cbd(
            variant.eta1(),
            &prf(&sigma, nonce, variant.eta1()),
        ));
        nonce += 1;
    }
    let mut s_hat = Vec::with_capacity(k);
    let mut e_hat = Vec::with_capacity(k);
    for i in 0..k {
        let mut poly = s[i];
        ntt(&mut poly);
        s_hat.push(poly);
        let mut poly = e[i];
        ntt(&mut poly);
        e_hat.push(poly);
    }
    let mut t_hat = Vec::with_capacity(k);
    for i in 0..k {
        let mut acc = [0i16; N];
        for j in 0..k {
            let product = poly_basemul(&matrix.rows[i][j], &s_hat[j]);
            acc = poly_add(&acc, &product);
        }
        t_hat.push(poly_add(&acc, &e_hat[i]));
    }
    let mut ek = Vec::with_capacity(variant.public_key_len());
    for poly in &t_hat {
        ek.extend_from_slice(&byte_encode(poly, 12));
    }
    ek.extend_from_slice(&rho);
    let mut dk = Vec::with_capacity(k * 384);
    for poly in &s_hat {
        dk.extend_from_slice(&byte_encode(poly, 12));
    }
    (ek, Zeroizing::new(dk))
}

fn kpke_encrypt(
    variant: MlKemVariant,
    ek: &[u8],
    message: &[u8; 32],
    coins: &[u8; 32],
) -> Result<Vec<u8>, MlKemError> {
    let k = variant.k();
    if ek.len() != variant.public_key_len() {
        return Err(MlKemError::Length);
    }
    let mut t_hat = Vec::with_capacity(k);
    for i in 0..k {
        let decoded = byte_decode(&ek[i * 384..(i + 1) * 384], 12)?;
        if decoded.iter().any(|&c| c as u16 >= Q_U16) {
            return Err(MlKemError::PublicKey);
        }
        t_hat.push(decoded);
    }
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&ek[k * 384..]);
    let matrix = generate_matrix(variant, &rho);

    let mut nonce = 0u8;
    let mut y = Vec::with_capacity(k);
    for _ in 0..k {
        y.push(sample_cbd(
            variant.eta1(),
            &prf(coins, nonce, variant.eta1()),
        ));
        nonce += 1;
    }
    let mut e1 = Vec::with_capacity(k);
    for _ in 0..k {
        e1.push(sample_cbd(
            variant.eta2(),
            &prf(coins, nonce, variant.eta2()),
        ));
        nonce += 1;
    }
    let e2 = sample_cbd(variant.eta2(), &prf(coins, nonce, variant.eta2()));
    let mut y_hat = Vec::with_capacity(k);
    for poly in &y {
        let mut transformed = *poly;
        ntt(&mut transformed);
        y_hat.push(transformed);
    }
    let mut u = Vec::with_capacity(k);
    for i in 0..k {
        let mut acc = [0i16; N];
        for j in 0..k {
            // A^T[i][j] = A[j][i]
            let product = poly_basemul(&matrix.rows[j][i], &y_hat[j]);
            acc = poly_add(&acc, &product);
        }
        inv_ntt(&mut acc);
        u.push(poly_add(&acc, &e1[i]));
    }
    let mut v_hat = [0i16; N];
    for i in 0..k {
        let product = poly_basemul(&t_hat[i], &y_hat[i]);
        v_hat = poly_add(&v_hat, &product);
    }
    inv_ntt(&mut v_hat);
    let mu = decode_message(message);
    let v = poly_add(&poly_add(&v_hat, &e2), &mu);
    let mut ciphertext = Vec::with_capacity(variant.ciphertext_len());
    for poly in &u {
        ciphertext.extend_from_slice(&encode_compressed(poly, variant.du()));
    }
    ciphertext.extend_from_slice(&encode_compressed(&v, variant.dv()));
    Ok(ciphertext)
}

fn kpke_decrypt(
    variant: MlKemVariant,
    dk_pke: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<[u8; 32]>, MlKemError> {
    let k = variant.k();
    if dk_pke.len() != k * 384 || ciphertext.len() != variant.ciphertext_len() {
        return Err(MlKemError::Ciphertext);
    }
    let c1_len = variant.c1_len();
    let (c1, c2) = ciphertext.split_at(c1_len);
    let mut u = Vec::with_capacity(k);
    for i in 0..k {
        let bytes = &c1[i * 32 * variant.du()..(i + 1) * 32 * variant.du()];
        u.push(decode_compressed(bytes, variant.du())?);
    }
    let v = decode_compressed(c2, variant.dv())?;
    let mut s_hat = Vec::with_capacity(k);
    for i in 0..k {
        s_hat.push(byte_decode(&dk_pke[i * 384..(i + 1) * 384], 12)?);
    }
    let mut product = [0i16; N];
    for i in 0..k {
        let mut transformed = u[i];
        ntt(&mut transformed);
        let term = poly_basemul(&s_hat[i], &transformed);
        product = poly_add(&product, &term);
    }
    inv_ntt(&mut product);
    let w = poly_sub(&v, &product);
    Ok(encode_message(&w))
}

/// Validated ML-KEM encapsulation (public) key.
#[derive(Clone)]
pub struct MlKemPublicKey {
    variant: MlKemVariant,
    bytes: Vec<u8>,
}
impl std::fmt::Debug for MlKemPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MlKemPublicKey({:?})", self.variant)
    }
}
impl MlKemPublicKey {
    /// Import an encoded public key and verify that every 12-bit polynomial
    /// coefficient is canonical (`< q`).
    ///
    /// Returns [`MlKemError::Length`] for the wrong size and
    /// [`MlKemError::PublicKey`] for non-canonical coefficient bytes.
    pub fn from_bytes(variant: MlKemVariant, bytes: &[u8]) -> Result<Self, MlKemError> {
        if bytes.len() != variant.public_key_len() {
            return Err(MlKemError::Length);
        }
        // Canonical modulus check on encoded t_hat coefficients.
        for chunk in bytes[..variant.k() * 384].as_chunks::<384>().0 {
            let poly = byte_decode(chunk, 12)?;
            if poly.iter().any(|&c| c as u16 >= Q_U16) {
                return Err(MlKemError::PublicKey);
            }
        }
        Ok(Self {
            variant,
            bytes: bytes.to_vec(),
        })
    }
    /// Return the parameter set this key was parsed with.
    pub fn variant(&self) -> MlKemVariant {
        self.variant
    }
    /// Borrow the encoded public-key bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
    /// Encapsulate a fresh shared secret using OS randomness.
    ///
    /// Returns `(ciphertext, shared_secret)`. The ciphertext must be sent to
    /// the private-key holder; the shared secret is used locally and never
    /// transmitted.
    pub fn encapsulate(&self) -> Result<(Vec<u8>, [u8; SHARED_SECRET_LEN]), MlKemError> {
        let mut randomness = [0u8; 32];
        crate::modern::rng::fill_random(&mut randomness).map_err(|_| MlKemError::Entropy)?;
        self.encapsulate_deterministic(&randomness)
    }
    /// Deterministic encapsulation with caller-supplied 32-byte randomness.
    pub fn encapsulate_deterministic(
        &self,
        randomness: &[u8; 32],
    ) -> Result<(Vec<u8>, [u8; SHARED_SECRET_LEN]), MlKemError> {
        let h = sha3_256(&self.bytes);
        let mut input = [0u8; 64];
        input[..32].copy_from_slice(randomness);
        input[32..].copy_from_slice(&h);
        let g = sha3_512(&input);
        let mut shared = [0u8; SHARED_SECRET_LEN];
        shared.copy_from_slice(&g[..32]);
        let mut coins = Zeroizing::new([0u8; 32]);
        coins.copy_from_slice(&g[32..]);
        let ciphertext = kpke_encrypt(self.variant, &self.bytes, randomness, &coins)?;
        Ok((ciphertext, shared))
    }
}

/// ML-KEM private key (expanded decapsulation key plus public key).
pub struct MlKemPrivateKey {
    variant: MlKemVariant,
    seed: Zeroizing<[u8; SEED_LEN]>,
    dk_pke: Zeroizing<Vec<u8>>,
    public: MlKemPublicKey,
    h_public: [u8; 32],
}
impl std::fmt::Debug for MlKemPrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MlKemPrivateKey({:?}, ..)", self.variant)
    }
}
impl MlKemPrivateKey {
    /// Generate a fresh key from a 64-byte OS-random seed.
    ///
    /// Returns [`MlKemError::Entropy`] if the OS random source fails; there is
    /// no deterministic fallback.
    pub fn generate(variant: MlKemVariant) -> Result<Self, MlKemError> {
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        crate::modern::rng::fill_random(&mut *seed).map_err(|_| MlKemError::Entropy)?;
        Self::from_seed_bytes(variant, &*seed)
    }
    /// Build from the 64-byte FIPS 203 seed `d || z`.
    pub fn from_seed_bytes(variant: MlKemVariant, seed: &[u8]) -> Result<Self, MlKemError> {
        if seed.len() != SEED_LEN {
            return Err(MlKemError::Seed);
        }
        let mut d = [0u8; 32];
        d.copy_from_slice(&seed[..32]);
        let (ek, dk_pke) = kpke_keygen(variant, &d);
        let h_public = sha3_256(&ek);
        let public = MlKemPublicKey::from_bytes(variant, &ek)?;
        let mut stored = Zeroizing::new([0u8; SEED_LEN]);
        stored.copy_from_slice(seed);
        Ok(Self {
            variant,
            seed: stored,
            dk_pke,
            public,
            h_public,
        })
    }
    /// Return the parameter set this key was generated with.
    pub fn variant(&self) -> MlKemVariant {
        self.variant
    }
    /// Return a copy of the matching public key for encapsulation.
    pub fn public_key(&self) -> MlKemPublicKey {
        self.public.clone()
    }
    /// Export the 64-byte `d || z` seed in zeroizing storage.
    ///
    /// This is the full key-generation seed; treat it with the same care as
    /// the private key itself.
    pub fn seed_bytes(&self) -> Zeroizing<[u8; SEED_LEN]> {
        Zeroizing::new(*self.seed)
    }
    /// Decapsulate a ciphertext and return the 32-byte shared secret, applying
    /// implicit rejection with `J(z || ciphertext)` on mismatch.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<[u8; SHARED_SECRET_LEN], MlKemError> {
        if ciphertext.len() != self.variant.ciphertext_len() {
            return Err(MlKemError::Ciphertext);
        }
        let message = kpke_decrypt(self.variant, &self.dk_pke, ciphertext)?;
        let mut input = [0u8; 64];
        input[..32].copy_from_slice(&*message);
        input[32..].copy_from_slice(&self.h_public);
        let g = sha3_512(&input);
        let mut shared = [0u8; SHARED_SECRET_LEN];
        shared.copy_from_slice(&g[..32]);
        let mut coins = Zeroizing::new([0u8; 32]);
        coins.copy_from_slice(&g[32..]);
        let reencrypted = kpke_encrypt(self.variant, self.public.as_bytes(), &message, &coins)?;
        let mut rejection_input = Vec::with_capacity(32 + ciphertext.len());
        rejection_input.extend_from_slice(&self.seed[32..]);
        rejection_input.extend_from_slice(ciphertext);
        let rejection = shake256(&rejection_input, SHARED_SECRET_LEN);
        let valid = reencrypted.ct_eq(ciphertext);
        let mut out = [0u8; SHARED_SECRET_LEN];
        for i in 0..SHARED_SECRET_LEN {
            out[i] = u8::conditional_select(&rejection[i], &shared[i], valid);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ntt_roundtrip_and_polymul_match_schoolbook() {
        let mut state = 0x1234_5678u32;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            (state % Q as u32) as i16
        };
        let mut poly = [0i16; N];
        for coeff in poly.iter_mut() {
            *coeff = next();
        }
        let original = poly;
        ntt(&mut poly);
        inv_ntt(&mut poly);
        assert_eq!(poly, original);

        let mut a = [0i16; N];
        let mut b = [0i16; N];
        for i in 0..N {
            a[i] = next();
            b[i] = next();
        }
        let mut a_hat = a;
        let mut b_hat = b;
        ntt(&mut a_hat);
        ntt(&mut b_hat);
        let product_hat = poly_basemul(&a_hat, &b_hat);
        let mut product = product_hat;
        inv_ntt(&mut product);
        let mut expected = [0i16; N];
        for (i, &left) in a.iter().enumerate() {
            for (j, &right) in b.iter().enumerate() {
                let index = (i + j) % N;
                let sign = if i + j >= N { -1i32 } else { 1i32 };
                let term = sign * i32::from(left) * i32::from(right);
                let updated = (i32::from(expected[index]) + term).rem_euclid(Q);
                expected[index] = updated as i16;
            }
        }
        assert_eq!(product, expected);
    }
}
