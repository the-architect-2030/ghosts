//! Pure-Rust GOST R 34.11-2012 (Streebog) and GOST R 34.10-2012 signatures
//! for the two I2P identity parameter sets (CryptoPro-A 256-bit and
//! TC26-A-512 512-bit).
//!
//! The Streebog transform tables are the published standard constants and the
//! curve parameters match the pinned I2P reference. Secret scalar arithmetic
//! uses generic `num-bigint` operations without a constant-time claim; legacy
//! compatibility paths are explicit and never the default for new identities.
use num_bigint::BigUint;
use std::sync::OnceLock;
use zeroize::Zeroizing;

mod tables;
use tables::*;

pub const STREEBOG_256_LEN: usize = 32;
pub const STREEBOG_512_LEN: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GostError {
    PublicKey,
    PrivateKey,
    Signature,
    Entropy,
    Oversized,
}
impl std::fmt::Display for GostError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "gost: {self:?}")
    }
}
impl std::error::Error for GostError {}

// ---- GOST R 34.11-2012 (Streebog) -----------------------------------------

type Block = [u8; 64];

fn xor_block(left: &Block, right: &Block) -> Block {
    let mut out = [0u8; 64];
    for i in 0..64 {
        out[i] = left[i] ^ right[i];
    }
    out
}

fn add_block(left: &Block, right: &Block) -> Block {
    let mut out = [0u8; 64];
    let mut carry = 0u16;
    for i in (0..64).rev() {
        let sum = u16::from(left[i]) + u16::from(right[i]) + carry;
        out[i] = sum as u8;
        carry = sum >> 8;
    }
    out
}

fn add_u32(block: &mut Block, mut value: u32) {
    for i in (0..64).rev() {
        if value == 0 {
            break;
        }
        let sum = u32::from(block[i]) + value;
        block[i] = sum as u8;
        value = sum >> 8;
    }
}

fn transform_f(input: &Block) -> Block {
    let mut out = [0u8; 64];
    for b in 0..8 {
        let r = T0[usize::from(input[b + 56])]
            ^ T1[usize::from(input[b + 48])]
            ^ T2[usize::from(input[b + 40])]
            ^ T3[usize::from(input[b + 32])]
            ^ T4[usize::from(input[b + 24])]
            ^ T5[usize::from(input[b + 16])]
            ^ T6[usize::from(input[b + 8])]
            ^ T7[usize::from(input[b])];
        out[b * 8..b * 8 + 8].copy_from_slice(&r.to_le_bytes());
    }
    out
}

fn constant_block(index: usize) -> Block {
    let mut out = [0u8; 64];
    for (i, value) in C[index].iter().enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&value.to_le_bytes());
    }
    out
}

fn transform_e(key: &Block, message: &Block) -> Block {
    let mut key = *key;
    let mut result = xor_block(&key, message);
    for i in 0..12 {
        result = transform_f(&result);
        key = xor_block(&key, &constant_block(i));
        key = transform_f(&key);
        result = xor_block(&key, &result);
    }
    result
}

fn g_n(n: &Block, h: &Block, m: &Block) -> Block {
    let mut result = xor_block(n, h);
    result = transform_f(&result);
    result = transform_e(&result, m);
    result = xor_block(&result, h);
    xor_block(&result, m)
}

fn streebog_state(iv: &Block, message: &[u8]) -> Block {
    let mut h = *iv;
    let mut n = [0u8; 64];
    let mut s = [0u8; 64];
    let mut remaining = message.len();
    while remaining >= 64 {
        let mut m = [0u8; 64];
        m.copy_from_slice(&message[remaining - 64..remaining]);
        h = g_n(&n, &h, &m);
        add_u32(&mut n, 512);
        s = add_block(&m, &s);
        remaining -= 64;
    }
    let leftover = &message[..remaining];
    let padding = 64 - remaining;
    let mut m = [0u8; 64];
    if padding > 0 {
        m[padding - 1] = 1;
    }
    m[padding..].copy_from_slice(leftover);
    h = g_n(&n, &h, &m);
    add_u32(&mut n, (remaining as u32).wrapping_mul(8));
    s = add_block(&m, &s);
    let zero = [0u8; 64];
    h = g_n(&zero, &h, &n);
    g_n(&zero, &h, &s)
}

/// GOST R 34.11-2012 Streebog-256 digest (first 32 bytes of the 512-bit state).
pub fn streebog256(message: &[u8]) -> [u8; STREEBOG_256_LEN] {
    let iv = [0x01u8; 64];
    let state = streebog_state(&iv, message);
    let mut out = [0u8; 32];
    out.copy_from_slice(&state[..32]);
    out
}

/// GOST R 34.11-2012 Streebog-512 digest.
pub fn streebog512(message: &[u8]) -> [u8; STREEBOG_512_LEN] {
    let iv = [0u8; 64];
    streebog_state(&iv, message)
}

/// Alias using the GOST standard naming.
pub fn gost_r3411_2012_256(message: &[u8]) -> [u8; 32] {
    streebog256(message)
}

/// Alias using the GOST standard naming.
pub fn gost_r3411_2012_512(message: &[u8]) -> [u8; 64] {
    streebog512(message)
}

// ---- GOST R 34.10-2012 elliptic-curve signatures --------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GostCurve {
    /// 256-bit CryptoPro-A parameter set (`signingKeyType=9`).
    CryptoProA,
    /// 512-bit TC26-A-512 parameter set (`signingKeyType=10`).
    Tc26A512,
}

struct CurveParams {
    p: BigUint,
    a: BigUint,
    b: BigUint,
    q: BigUint,
    gx: BigUint,
    gy: BigUint,
    key_len: usize,
}

fn parse_hex(text: &str) -> BigUint {
    BigUint::parse_bytes(text.as_bytes(), 16).expect("valid curve constant")
}

fn params(kind: GostCurve) -> &'static CurveParams {
    static CRYPTO_PRO: OnceLock<CurveParams> = OnceLock::new();
    static TC26: OnceLock<CurveParams> = OnceLock::new();
    match kind {
        GostCurve::CryptoProA => CRYPTO_PRO.get_or_init(|| CurveParams {
            p: parse_hex(CRYPTO_PRO_A_P),
            a: parse_hex(CRYPTO_PRO_A_A),
            b: parse_hex(CRYPTO_PRO_A_B),
            q: parse_hex(CRYPTO_PRO_A_Q),
            gx: parse_hex(CRYPTO_PRO_A_GX),
            gy: parse_hex(CRYPTO_PRO_A_GY),
            key_len: 32,
        }),
        GostCurve::Tc26A512 => TC26.get_or_init(|| CurveParams {
            p: parse_hex(TC26_A_512_P),
            a: parse_hex(TC26_A_512_A),
            b: parse_hex(TC26_A_512_B),
            q: parse_hex(TC26_A_512_Q),
            gx: parse_hex(TC26_A_512_GX),
            gy: parse_hex(TC26_A_512_GY),
            key_len: 64,
        }),
    }
}

impl GostCurve {
    pub const fn key_len(self) -> usize {
        match self {
            Self::CryptoProA => 32,
            Self::Tc26A512 => 64,
        }
    }
    pub const fn public_key_len(self) -> usize {
        self.key_len() * 2
    }
    pub const fn signature_len(self) -> usize {
        self.key_len() * 2
    }
    fn digest(self, message: &[u8]) -> Vec<u8> {
        match self {
            Self::CryptoProA => streebog256(message).to_vec(),
            Self::Tc26A512 => streebog512(message).to_vec(),
        }
    }
}

#[derive(Clone)]
struct Point {
    x: BigUint,
    y: BigUint,
    z: BigUint,
}
impl Point {
    fn infinity() -> Self {
        Self {
            x: BigUint::from(0u8),
            y: BigUint::from(0u8),
            z: BigUint::from(0u8),
        }
    }
    fn generator(p: &CurveParams) -> Self {
        Self {
            x: p.gx.clone(),
            y: p.gy.clone(),
            z: BigUint::from(1u8),
        }
    }
    fn is_infinity(&self) -> bool {
        self.z == BigUint::from(0u8)
    }
    fn affine(&self, params: &CurveParams) -> Option<(BigUint, BigUint)> {
        if self.is_infinity() {
            return None;
        }
        let p = &params.p;
        let z_inv = self.z.modpow(&(p - BigUint::from(2u8)), p);
        let z2 = mod_mul(&z_inv, &z_inv, p);
        let z3 = mod_mul(&z2, &z_inv, p);
        Some((mod_mul(&self.x, &z2, p), mod_mul(&self.y, &z3, p)))
    }
}

fn mod_add(a: &BigUint, b: &BigUint, p: &BigUint) -> BigUint {
    let sum = a + b;
    if &sum >= p { sum - p } else { sum }
}
fn mod_sub(a: &BigUint, b: &BigUint, p: &BigUint) -> BigUint {
    if a >= b { a - b } else { p - (b - a) }
}
fn mod_mul(a: &BigUint, b: &BigUint, p: &BigUint) -> BigUint {
    (a * b) % p
}

fn point_double(point: &Point, params: &CurveParams) -> Point {
    if point.is_infinity() || point.y == BigUint::from(0u8) {
        return Point::infinity();
    }
    let p = &params.p;
    let xx = mod_mul(&point.x, &point.x, p);
    let yy = mod_mul(&point.y, &point.y, p);
    let yyyy = mod_mul(&yy, &yy, p);
    let zz = mod_mul(&point.z, &point.z, p);
    let zzzz = mod_mul(&zz, &zz, p);
    let s = mod_mul(&mod_add(&point.x, &point.x, p), &mod_add(&yy, &yy, p), p);
    let three_xx = mod_add(&mod_add(&xx, &xx, p), &xx, p);
    let m = mod_add(&three_xx, &mod_mul(&params.a, &zzzz, p), p);
    let tt = mod_sub(&mod_mul(&m, &m, p), &mod_add(&s, &s, p), p);
    let yyyy2 = mod_add(&yyyy, &yyyy, p);
    let yyyy4 = mod_add(&yyyy2, &yyyy2, p);
    let yyyy8 = mod_add(&yyyy4, &yyyy4, p);
    let y3 = mod_sub(&mod_mul(&m, &mod_sub(&s, &tt, p), p), &yyyy8, p);
    let z3 = mod_mul(&mod_add(&point.y, &point.y, p), &point.z, p);
    Point {
        x: tt,
        y: y3,
        z: z3,
    }
}

fn point_add(left: &Point, right: &Point, params: &CurveParams) -> Point {
    if left.is_infinity() {
        return right.clone();
    }
    if right.is_infinity() {
        return left.clone();
    }
    let p = &params.p;
    let z1z1 = mod_mul(&left.z, &left.z, p);
    let z2z2 = mod_mul(&right.z, &right.z, p);
    let u1 = mod_mul(&left.x, &z2z2, p);
    let u2 = mod_mul(&right.x, &z1z1, p);
    let s1 = mod_mul(&left.y, &mod_mul(&z2z2, &right.z, p), p);
    let s2 = mod_mul(&right.y, &mod_mul(&z1z1, &left.z, p), p);
    let h = mod_sub(&u2, &u1, p);
    let r = mod_sub(&s2, &s1, p);
    if h == BigUint::from(0u8) {
        return if r == BigUint::from(0u8) {
            point_double(left, params)
        } else {
            Point::infinity()
        };
    }
    let hh = mod_mul(&h, &h, p);
    let hhh = mod_mul(&hh, &h, p);
    let v = mod_mul(&u1, &hh, p);
    let x3 = mod_sub(
        &mod_sub(&mod_mul(&r, &r, p), &hhh, p),
        &mod_add(&v, &v, p),
        p,
    );
    let y3 = mod_sub(
        &mod_mul(&r, &mod_sub(&v, &x3, p), p),
        &mod_mul(&s1, &hhh, p),
        p,
    );
    let z3 = mod_mul(&mod_mul(&h, &left.z, p), &right.z, p);
    Point {
        x: x3,
        y: y3,
        z: z3,
    }
}

fn point_mul(scalar: &BigUint, base: &Point, params: &CurveParams) -> Point {
    let mut result = Point::infinity();
    for bit in (0..scalar.bits()).rev() {
        result = point_double(&result, params);
        if scalar.bit(bit) {
            result = point_add(&result, base, params);
        }
    }
    result
}

fn mod_inverse(value: &BigUint, modulus: &BigUint) -> Option<BigUint> {
    let one = BigUint::from(1u8);
    let zero = BigUint::from(0u8);
    let mut t = zero.clone();
    let mut new_t = one.clone();
    let mut r = modulus.clone();
    let mut new_r = value % modulus;
    while new_r != zero {
        let q = &r / &new_r;
        let reduced = (&q * &new_t) % modulus;
        let next_t = if t >= reduced {
            &t - reduced
        } else {
            &t + modulus - reduced
        };
        t = new_t;
        new_t = next_t;
        let next_r = &r - &q * &new_r;
        r = new_r;
        new_r = next_r;
    }
    (r == one).then_some(t)
}

fn fixed(value: &BigUint, len: usize) -> Result<Vec<u8>, GostError> {
    let bytes = value.to_bytes_be();
    if bytes.len() > len {
        return Err(GostError::Signature);
    }
    let mut out = vec![0u8; len];
    out[len - bytes.len()..].copy_from_slice(&bytes);
    Ok(out)
}

/// Validated raw `x || y` GOST public key.
#[derive(Clone)]
pub struct GostPublicKey {
    curve: GostCurve,
    point: Point,
    bytes: Vec<u8>,
}
impl std::fmt::Debug for GostPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "GostPublicKey({:?}, ..)", self.curve)
    }
}
impl GostPublicKey {
    pub fn from_bytes(curve: GostCurve, bytes: &[u8]) -> Result<Self, GostError> {
        let params = params(curve);
        let width = params.key_len;
        if bytes.len() != width * 2 {
            return Err(GostError::PublicKey);
        }
        let x = BigUint::from_bytes_be(&bytes[..width]);
        let y = BigUint::from_bytes_be(&bytes[width..]);
        if x >= params.p || y >= params.p {
            return Err(GostError::PublicKey);
        }
        // y^2 == x^3 + a*x + b (mod p)
        let lhs = mod_mul(&y, &y, &params.p);
        let x2 = mod_mul(&x, &x, &params.p);
        let x3 = mod_mul(&x2, &x, &params.p);
        let ax = mod_mul(&params.a, &x, &params.p);
        let rhs = mod_add(&mod_add(&x3, &ax, &params.p), &params.b, &params.p);
        if lhs != rhs {
            return Err(GostError::PublicKey);
        }
        let point = Point {
            x,
            y,
            z: BigUint::from(1u8),
        };
        if !point_mul(&params.q, &point, params).is_infinity() {
            return Err(GostError::PublicKey);
        }
        Ok(Self {
            curve,
            point,
            bytes: bytes.to_vec(),
        })
    }
    pub fn curve(&self) -> GostCurve {
        self.curve
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
    /// Verify a fixed-width raw `r || s` signature.
    pub fn verify_raw(&self, message: &[u8], signature: &[u8]) -> bool {
        let params = params(self.curve);
        let width = params.key_len;
        if signature.len() != width * 2 {
            return false;
        }
        let r = BigUint::from_bytes_be(&signature[..width]);
        let s = BigUint::from_bytes_be(&signature[width..]);
        let zero = BigUint::from(0u8);
        if r == zero || s == zero || r >= params.q || s >= params.q {
            return false;
        }
        let digest = BigUint::from_bytes_be(&self.curve.digest(message));
        let h = digest % &params.q;
        let Some(h_inv) = mod_inverse(&h, &params.q) else {
            return false;
        };
        let z1 = (&s * &h_inv) % &params.q;
        let z2 = ((&params.q - &r) * &h_inv) % &params.q;
        let generator = Point::generator(params);
        let point = point_add(
            &point_mul(&z1, &generator, params),
            &point_mul(&z2, &self.point, params),
            params,
        );
        let Some((x, _)) = point.affine(params) else {
            return false;
        };
        (x % &params.q) == r
    }
}

/// GOST R 34.10-2012 signing key with fixed-width scalar encoding.
pub struct GostPrivateKey {
    curve: GostCurve,
    scalar: Zeroizing<Vec<u8>>,
}
impl std::fmt::Debug for GostPrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "GostPrivateKey({:?}, ..)", self.curve)
    }
}
impl GostPrivateKey {
    pub fn from_bytes(curve: GostCurve, bytes: &[u8]) -> Result<Self, GostError> {
        let width = curve.key_len();
        if bytes.len() != width {
            return Err(GostError::PrivateKey);
        }
        let value = BigUint::from_bytes_be(bytes);
        if value == BigUint::from(0u8) || value >= params(curve).q {
            return Err(GostError::PrivateKey);
        }
        Ok(Self {
            curve,
            scalar: Zeroizing::new(bytes.to_vec()),
        })
    }
    pub fn generate(curve: GostCurve) -> Result<Self, GostError> {
        let width = curve.key_len();
        let q = &params(curve).q;
        for _ in 0..256 {
            let mut bytes = Zeroizing::new(vec![0u8; width]);
            crate::modern::rng::fill_random(&mut bytes).map_err(|_| GostError::Entropy)?;
            let value = BigUint::from_bytes_be(&bytes);
            if value != BigUint::from(0u8) && value < *q {
                return Ok(Self {
                    curve,
                    scalar: bytes,
                });
            }
        }
        Err(GostError::Entropy)
    }
    pub fn curve(&self) -> GostCurve {
        self.curve
    }
    pub fn scalar_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.scalar.to_vec())
    }
    pub fn public_key(&self) -> GostPublicKey {
        let params = params(self.curve);
        let scalar = BigUint::from_bytes_be(&self.scalar);
        let point = point_mul(&scalar, &Point::generator(params), params);
        let (x, y) = point.affine(params).expect("nonzero private scalar");
        let width = params.key_len;
        let mut bytes = vec![0u8; width * 2];
        let x_bytes = fixed(&x, width).expect("coordinate fits field");
        let y_bytes = fixed(&y, width).expect("coordinate fits field");
        bytes[..width].copy_from_slice(&x_bytes);
        bytes[width..].copy_from_slice(&y_bytes);
        GostPublicKey {
            curve: self.curve,
            point,
            bytes,
        }
    }
    /// Deterministic raw `r || s` signature using Streebog-derived nonces.
    pub fn sign_raw(&self, message: &[u8]) -> Result<Vec<u8>, GostError> {
        let params = params(self.curve);
        let width = params.key_len;
        let d = BigUint::from_bytes_be(&self.scalar);
        let digest_bytes = self.curve.digest(message);
        let h = BigUint::from_bytes_be(&digest_bytes) % &params.q;
        if h == BigUint::from(0u8) {
            return Err(GostError::Signature);
        }
        for counter in 0u32..256 {
            let mut input = Vec::with_capacity(width + digest_bytes.len() + 4);
            input.extend_from_slice(&self.scalar);
            input.extend_from_slice(&digest_bytes);
            input.extend_from_slice(&counter.to_be_bytes());
            let hash = self.curve.digest(&input);
            let candidate = BigUint::from_bytes_be(&hash);
            if candidate == BigUint::from(0u8) || candidate >= params.q {
                continue;
            }
            let point = point_mul(&candidate, &Point::generator(params), params);
            let Some((x, _)) = point.affine(params) else {
                continue;
            };
            let r = x % &params.q;
            if r == BigUint::from(0u8) {
                continue;
            }
            let s = (&r * &d + &candidate * &h) % &params.q;
            if s == BigUint::from(0u8) {
                continue;
            }
            let mut out = vec![0u8; width * 2];
            let r_bytes = fixed(&r, width)?;
            let s_bytes = fixed(&s, width)?;
            out[..width].copy_from_slice(&r_bytes);
            out[width..].copy_from_slice(&s_bytes);
            return Ok(out);
        }
        Err(GostError::Signature)
    }
}

/// Verify a raw GOST signature against a raw `x || y` public key.
pub fn verify_raw(curve: GostCurve, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    GostPublicKey::from_bytes(curve, public_key).is_ok_and(|key| key.verify_raw(message, signature))
}
