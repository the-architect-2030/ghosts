//! NIST ECDSA (P-256, P-384, P-521) verification, signing and P-256 helpers.
//!
//! # What this module does
//!
//! Elliptic Curve Digital Signature Algorithm (ECDSA) is used in several
//! places: TLS certificate verification (M25), router-family certificates
//! (M55), legacy I2P identities (M63), and legacy ECIES-P256 encryption (M64).
//! The module implements the curve arithmetic in pure Rust
//! over `num-bigint` and never calls a native crypto library.
//!
//! # Supported formats
//!
//! * **I2P raw keys/signatures:** public keys are `x || y` with no SEC1 prefix
//!   (`64/96/132` bytes for P-256/P-384/P-521); signatures are fixed-width raw
//!   `r || s` (`64/96/132` bytes).
//! * **TLS / X.509:** uncompressed SEC1 public keys (`0x04 || x || y`), DER
//!   signatures and SubjectPublicKeyInfo parsing.
//! * **Digests:** P-256 uses SHA-256, P-384 uses SHA-384 and P-521 uses SHA-512.
//!
//! Signing uses deterministic RFC 6979 nonces. Verification rejects off-curve
//! points, out-of-range coordinates, zero or oversized signature components
//! and malformed DER.
//!
//! # Security notes
//!
//! Scalar arithmetic is generic big-integer code and is **not constant-time**;
//! intermediate `BigUint` values are not fully wiped. This is a documented
//! residual risk for legacy compatibility and local certificate/family signing.
//! No foreign backend or assembly is used.
//!
//! # Example
//!
//! ```
//! use ghosts_i2p_crypto::ecdsa::{Curve, EcdsaPrivateKey, verify_raw};
//!
//! let key = EcdsaPrivateKey::from_scalar_bytes(Curve::P256, &[1]).expect("valid scalar");
//! let signature = key.sign_raw(b"router family proof").expect("sign");
//! let public = key.public_key();
//! assert!(verify_raw(Curve::P256, public.as_bytes(), b"router family proof", &signature));
//! ```
use hmac::{Hmac, Mac};
use num_bigint::BigUint;
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::sync::OnceLock;
use zeroize::Zeroizing;

/// Maximum accepted DER input size, in bytes, for keys and signatures.
pub const MAX_DER_LEN: usize = 16 * 1024;
const P256_FIELD_LEN: usize = 32;
const P256_ORDER_LEN: usize = 32;

const P256_OID: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const EC_PUBLIC_KEY_OID: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];

/// Failure while parsing a key/signature or performing an ECDSA operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// A DER structure was malformed, non-canonical or had the wrong tags.
    Der,
    /// A public key had the wrong length, was off-curve or out of range.
    PublicKey,
    /// A private key encoding was invalid or did not match its public key.
    PrivateKey,
    /// A signature was invalid, malformed or out of range.
    Signature,
    /// A scalar was zero, out of range or could not be generated.
    KeyRange,
    /// An input exceeded the bounded DER size limit.
    Oversized,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ecdsa: {self:?}")
    }
}
impl std::error::Error for Error {}

/// NIST prime curves supported by this module.
///
/// The curve determines coordinate width, hash algorithm and order length; a
/// key or signature must always be used with the curve it was created for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Curve {
    /// NIST P-256 (`secp256r1`) with SHA-256 and 32-byte scalars.
    P256,
    /// NIST P-384 (`secp384r1`) with SHA-384 and 48-byte scalars.
    P384,
    /// NIST P-521 (`secp521r1`) with SHA-512 and 66-byte scalars.
    P521,
}
impl Curve {
    fn digest(self, message: &[u8]) -> Vec<u8> {
        match self {
            Self::P256 => Sha256::digest(message).to_vec(),
            Self::P384 => Sha384::digest(message).to_vec(),
            Self::P521 => Sha512::digest(message).to_vec(),
        }
    }
    /// I2P raw public-key length (`x || y`, no SEC1 prefix).
    pub const fn raw_public_key_len(self) -> usize {
        match self {
            Self::P256 => 64,
            Self::P384 => 96,
            Self::P521 => 132,
        }
    }
    /// I2P raw signature length (`r || s`, fixed-width big-endian).
    pub const fn raw_signature_len(self) -> usize {
        self.raw_public_key_len()
    }
    /// Private scalar / coordinate width (`order_len`).
    pub const fn scalar_len(self) -> usize {
        match self {
            Self::P256 => 32,
            Self::P384 => 48,
            Self::P521 => 66,
        }
    }
    fn hash_len(self) -> usize {
        match self {
            Self::P256 => 32,
            Self::P384 => 48,
            Self::P521 => 64,
        }
    }
    fn hmac(self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        match self {
            Self::P256 => hmac_sha256(key, parts).to_vec(),
            Self::P384 => {
                let mut mac = <Hmac<Sha384> as Mac>::new_from_slice(key)
                    .expect("HMAC accepts any key length");
                for part in parts {
                    mac.update(part);
                }
                mac.finalize().into_bytes().to_vec()
            }
            Self::P521 => {
                let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(key)
                    .expect("HMAC accepts any key length");
                for part in parts {
                    mac.update(part);
                }
                mac.finalize().into_bytes().to_vec()
            }
        }
    }
}

struct CurveParams {
    p: BigUint,
    a: BigUint,
    b: BigUint,
    n: BigUint,
    gx: BigUint,
    gy: BigUint,
    field_len: usize,
    order_len: usize,
}
impl CurveParams {
    fn new(hex: [&str; 6], field_len: usize, order_len: usize) -> Self {
        let parse = |s: &str| BigUint::parse_bytes(s.as_bytes(), 16).expect("curve constant");
        let p = parse(hex[0]);
        let a = parse(hex[1]);
        Self {
            p,
            a,
            b: parse(hex[2]),
            n: parse(hex[3]),
            gx: parse(hex[4]),
            gy: parse(hex[5]),
            field_len,
            order_len,
        }
    }
    fn generator(&self) -> JacPoint {
        JacPoint {
            x: self.gx.clone(),
            y: self.gy.clone(),
            z: BigUint::from(1u8),
        }
    }
}

fn curve_params(kind: Curve) -> &'static CurveParams {
    static P256: OnceLock<CurveParams> = OnceLock::new();
    static P384: OnceLock<CurveParams> = OnceLock::new();
    static P521: OnceLock<CurveParams> = OnceLock::new();
    match kind {
        Curve::P256 => P256.get_or_init(|| {
            CurveParams::new(
                [
                    "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
                    "ffffffff00000001000000000000000000000000fffffffffffffffffffffffc",
                    "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",
                    "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
                    "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
                    "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
                ],
                32,
                32,
            )
        }),
        Curve::P384 => P384.get_or_init(|| {
            CurveParams::new(
                [
                    "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
                    "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffc",
                    "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef",
                    "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
                    "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
                    "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
                ],
                48,
                48,
            )
        }),
        Curve::P521 => P521.get_or_init(|| {
            CurveParams::new(
                [
                    "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                    "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffc",
                    "0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00",
                    "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409",
                    "00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66",
                    "011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650",
                ],
                66,
                66,
            )
        }),
    }
}

#[derive(Clone)]
struct JacPoint {
    x: BigUint,
    y: BigUint,
    z: BigUint,
}
impl JacPoint {
    fn infinity() -> Self {
        Self {
            x: BigUint::from(0u8),
            y: BigUint::from(0u8),
            z: BigUint::from(0u8),
        }
    }
    fn is_infinity(&self) -> bool {
        self.z == BigUint::from(0u8)
    }
    fn affine(&self, params: &CurveParams) -> Option<(BigUint, BigUint)> {
        if self.is_infinity() {
            return None;
        }
        let p_minus_2 = &params.p - BigUint::from(2u8);
        let z_inv = self.z.modpow(&p_minus_2, &params.p);
        let z_inv2 = mod_mul(&z_inv, &z_inv, &params.p);
        let z_inv3 = mod_mul(&z_inv2, &z_inv, &params.p);
        Some((
            mod_mul(&self.x, &z_inv2, &params.p),
            mod_mul(&self.y, &z_inv3, &params.p),
        ))
    }
}
fn mod_add(a: &BigUint, b: &BigUint, m: &BigUint) -> BigUint {
    let sum = a + b;
    if &sum >= m { sum - m } else { sum }
}
fn mod_sub(a: &BigUint, b: &BigUint, m: &BigUint) -> BigUint {
    if a >= b { a - b } else { m - (b - a) }
}
fn mod_mul(a: &BigUint, b: &BigUint, m: &BigUint) -> BigUint {
    (a * b) % m
}
fn point_double(point: &JacPoint, params: &CurveParams) -> JacPoint {
    if point.is_infinity() || point.y == BigUint::from(0u8) {
        return JacPoint::infinity();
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
    JacPoint {
        x: tt,
        y: y3,
        z: z3,
    }
}
fn point_add(left: &JacPoint, right: &JacPoint, params: &CurveParams) -> JacPoint {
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
            JacPoint::infinity()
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
    JacPoint {
        x: x3,
        y: y3,
        z: z3,
    }
}
fn point_mul(scalar: &BigUint, base: &JacPoint, params: &CurveParams) -> JacPoint {
    let mut result = JacPoint::infinity();
    let bits = scalar.bits();
    for bit in (0..bits).rev() {
        result = point_double(&result, params);
        if scalar.bit(bit) {
            result = point_add(&result, base, params);
        }
    }
    result
}
fn parse_uncompressed_public_key(kind: Curve, public_key: &[u8]) -> Result<JacPoint, Error> {
    let params = curve_params(kind);
    let expected = 1usize
        .checked_add(params.field_len.saturating_mul(2))
        .ok_or(Error::PublicKey)?;
    if public_key.len() != expected || public_key[0] != 0x04 {
        return Err(Error::PublicKey);
    }
    let x = BigUint::from_bytes_be(&public_key[1..1 + params.field_len]);
    let y = BigUint::from_bytes_be(&public_key[1 + params.field_len..]);
    if x >= params.p || y >= params.p {
        return Err(Error::PublicKey);
    }
    let lhs = mod_mul(&y, &y, &params.p);
    let x2 = mod_mul(&x, &x, &params.p);
    let x3 = mod_mul(&x2, &x, &params.p);
    let ax = mod_mul(&params.a, &x, &params.p);
    let rhs = mod_add(&mod_add(&x3, &ax, &params.p), &params.b, &params.p);
    if lhs != rhs {
        return Err(Error::PublicKey);
    }
    Ok(JacPoint {
        x,
        y,
        z: BigUint::from(1u8),
    })
}

/// Validated uncompressed P-256 public key.
#[derive(Clone)]
pub struct P256PublicKey {
    point: JacPoint,
    bytes: [u8; 65],
}
impl std::fmt::Debug for P256PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("P256PublicKey(..)")
    }
}
impl P256PublicKey {
    /// Parse an uncompressed SEC1 P-256 public key (`0x04 || x || y`, 65 bytes).
    ///
    /// The point must lie on the P-256 curve; otherwise [`Error::PublicKey`]
    /// is returned.
    pub fn from_sec1(bytes: &[u8]) -> Result<Self, Error> {
        let point = parse_uncompressed_public_key(Curve::P256, bytes)?;
        let bytes: [u8; 65] = bytes.try_into().map_err(|_| Error::PublicKey)?;
        Ok(Self { point, bytes })
    }
    /// Borrow the canonical 65-byte uncompressed SEC1 encoding.
    pub fn as_bytes(&self) -> &[u8; 65] {
        &self.bytes
    }
    /// Parse the I2P raw `x || y` P-256 public key form (no SEC1 prefix).
    pub fn from_raw_xy(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != 64 {
            return Err(Error::PublicKey);
        }
        let mut sec1 = [0u8; 65];
        sec1[0] = 0x04;
        sec1[1..].copy_from_slice(bytes);
        Self::from_sec1(&sec1)
    }
    /// Return the I2P raw `x || y` P-256 public key form.
    pub fn to_raw_xy(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out.copy_from_slice(&self.bytes[1..]);
        out
    }
    /// Verify a 64-byte raw `r || s` P-256/SHA-256 signature over `message`.
    ///
    /// Returns `false` for a wrong signature length or invalid signature.
    pub fn verify_sha256_raw(&self, message: &[u8], signature: &[u8]) -> bool {
        let Ok(raw): Result<[u8; 64], _> = signature.try_into() else {
            return false;
        };
        let (r, s) = raw_signature_components(&raw, P256_ORDER_LEN);
        verify_point(Curve::P256, &self.point, &Sha256::digest(message), &r, &s)
    }
}

fn raw_signature_components(signature: &[u8], order_len: usize) -> (BigUint, BigUint) {
    let (r, s) = signature.split_at(order_len);
    (BigUint::from_bytes_be(r), BigUint::from_bytes_be(s))
}

fn verify_point(
    kind: Curve,
    public_point: &JacPoint,
    digest: &[u8],
    r: &BigUint,
    s: &BigUint,
) -> bool {
    let params = curve_params(kind);
    if r == &BigUint::from(0u8) || s == &BigUint::from(0u8) || r >= &params.n || s >= &params.n {
        return false;
    }
    let digest_bytes = if digest.len() > params.order_len {
        &digest[..params.order_len]
    } else {
        digest
    };
    let z = BigUint::from_bytes_be(digest_bytes) % &params.n;
    let n_minus_2 = &params.n - BigUint::from(2u8);
    let w = s.modpow(&n_minus_2, &params.n);
    let u1 = (&z * &w) % &params.n;
    let u2 = (r * &w) % &params.n;
    let generator = params.generator();
    let p1 = point_mul(&u1, &generator, params);
    let p2 = point_mul(&u2, public_point, params);
    let sum = point_add(&p1, &p2, params);
    let Some((x, _)) = sum.affine(params) else {
        return false;
    };
    (x % &params.n) == *r
}

/// Verify a raw `r || s` P-256 SHA-256 signature against an uncompressed SEC1
/// public key.
pub fn verify_p256_raw(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Ok(public) = P256PublicKey::from_sec1(public_key) else {
        return false;
    };
    public.verify_sha256_raw(message, signature)
}

/// Verify a DER-encoded ECDSA signature with the curve-matched SHA-2 digest.
pub fn verify_der(
    curve: Curve,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    let params = curve_params(curve);
    let public_point = parse_uncompressed_public_key(curve, public_key)?;
    let (r, s) = parse_ecdsa_signature(signature, params.order_len).ok_or(Error::Signature)?;
    if verify_point(curve, &public_point, &curve.digest(message), &r, &s) {
        Ok(())
    } else {
        Err(Error::Signature)
    }
}

fn der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    if input.len() < 2 || input[0] & 0x1f == 0x1f {
        return None;
    }
    let tag = input[0];
    let len_byte = input[1];
    let (len, offset) = if len_byte < 0x80 {
        (usize::from(len_byte), 2)
    } else {
        let count = usize::from(len_byte & 0x7f);
        if count == 0 || count > 4 || input.len() < 2 + count {
            return None;
        }
        let mut len = 0usize;
        for &b in &input[2..2 + count] {
            len = len.checked_mul(256)?.checked_add(usize::from(b))?;
        }
        (len, 2 + count)
    };
    let end = offset.checked_add(len)?;
    input.get(..end)?;
    Some((tag, &input[offset..end], &input[end..]))
}

fn parse_der_integer(bytes: &[u8], max_len: usize) -> Option<BigUint> {
    if bytes.is_empty() || bytes.len() > max_len + 2 || bytes[0] & 0x80 != 0 {
        return None;
    }
    let value = if bytes[0] == 0 {
        if bytes.len() > 1 && bytes[1] & 0x80 == 0 {
            return None;
        }
        &bytes[1..]
    } else {
        bytes
    };
    if value.is_empty() || value.len() > max_len {
        return None;
    }
    let integer = BigUint::from_bytes_be(value);
    if integer == BigUint::from(0u8) {
        return None;
    }
    Some(integer)
}

fn parse_ecdsa_signature(signature: &[u8], order_len: usize) -> Option<(BigUint, BigUint)> {
    if signature.len() > MAX_DER_LEN {
        return None;
    }
    let (tag, sequence, rest) = der_tlv(signature)?;
    if tag != 0x30 || !rest.is_empty() {
        return None;
    }
    let (tag, r, rest) = der_tlv(sequence)?;
    if tag != 0x02 {
        return None;
    }
    let (tag, s, rest) = der_tlv(rest)?;
    if tag != 0x02 || !rest.is_empty() {
        return None;
    }
    Some((
        parse_der_integer(r, order_len)?,
        parse_der_integer(s, order_len)?,
    ))
}

/// Validated P-256 private scalar for local family-membership signing.
pub struct P256PrivateKey {
    scalar: Zeroizing<[u8; P256_ORDER_LEN]>,
}
impl std::fmt::Debug for P256PrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("P256PrivateKey(..)")
    }
}
impl P256PrivateKey {
    /// Generate a private key from OS entropy; never uses a fallback.
    pub fn generate() -> Result<Self, Error> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        for _ in 0..256 {
            getrandom::getrandom(&mut *bytes).map_err(|_| Error::KeyRange)?;
            if let Ok(key) = Self::from_scalar_bytes(&*bytes) {
                return Ok(key);
            }
        }
        Err(Error::KeyRange)
    }

    /// Parse a big-endian scalar shorter than or equal to 32 bytes.
    pub fn from_scalar_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.is_empty() || bytes.len() > P256_FIELD_LEN {
            return Err(Error::KeyRange);
        }
        let mut scalar = Zeroizing::new([0u8; P256_ORDER_LEN]);
        scalar[P256_ORDER_LEN - bytes.len()..].copy_from_slice(bytes);
        let value = BigUint::from_bytes_be(&*scalar);
        let params = curve_params(Curve::P256);
        if value == BigUint::from(0u8) || value >= params.n {
            return Err(Error::KeyRange);
        }
        Ok(Self { scalar })
    }

    /// Parse a SEC1 `ECPrivateKey` DER structure for P-256.
    pub fn from_sec1_der(der: &[u8]) -> Result<Self, Error> {
        if der.is_empty() || der.len() > MAX_DER_LEN {
            return Err(if der.len() > MAX_DER_LEN {
                Error::Oversized
            } else {
                Error::PrivateKey
            });
        }
        let (tag, seq, rest) = der_tlv(der).ok_or(Error::Der)?;
        if tag != 0x30 || !rest.is_empty() {
            return Err(Error::Der);
        }
        let (tag, version, rest) = der_tlv(seq).ok_or(Error::Der)?;
        if tag != 0x02 || parse_der_integer(version, 4) != Some(BigUint::from(1u8)) {
            return Err(Error::PrivateKey);
        }
        let (tag, private, rest) = der_tlv(rest).ok_or(Error::Der)?;
        if tag != 0x04 || private.is_empty() || private.len() > 32 {
            return Err(Error::PrivateKey);
        }
        let key = Self::from_scalar_bytes(private)?;
        let mut rest = rest;
        let mut seen_params = false;
        let mut seen_public = false;
        while !rest.is_empty() {
            let (tag, inner, next) = der_tlv(rest).ok_or(Error::Der)?;
            rest = next;
            match tag {
                0xa0 if !seen_params && !seen_public => {
                    seen_params = true;
                    let (tag, oid, tail) = der_tlv(inner).ok_or(Error::Der)?;
                    if tag != 0x06 || !tail.is_empty() || oid != P256_OID {
                        return Err(Error::PrivateKey);
                    }
                }
                0xa1 if !seen_public => {
                    seen_public = true;
                    let (tag, bits, tail) = der_tlv(inner).ok_or(Error::Der)?;
                    if tag != 0x03 || !tail.is_empty() || bits.first() != Some(&0) {
                        return Err(Error::PrivateKey);
                    }
                    if bits[1..] != key.public_key_sec1() {
                        return Err(Error::PrivateKey);
                    }
                }
                _ => return Err(Error::Der),
            }
        }
        Ok(key)
    }

    /// Parse a PKCS#8 `PrivateKeyInfo` DER structure containing a P-256 SEC1 key.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, Error> {
        if der.is_empty() || der.len() > MAX_DER_LEN {
            return Err(if der.len() > MAX_DER_LEN {
                Error::Oversized
            } else {
                Error::PrivateKey
            });
        }
        let (tag, seq, rest) = der_tlv(der).ok_or(Error::Der)?;
        if tag != 0x30 || !rest.is_empty() {
            return Err(Error::Der);
        }
        let (tag, version, rest) = der_tlv(seq).ok_or(Error::Der)?;
        if tag != 0x02 || version != [0] {
            return Err(Error::PrivateKey);
        }
        let (tag, alg, rest) = der_tlv(rest).ok_or(Error::Der)?;
        if tag != 0x30 {
            return Err(Error::PrivateKey);
        }
        let (tag, oid, alg_tail) = der_tlv(alg).ok_or(Error::Der)?;
        if tag != 0x06 || oid != EC_PUBLIC_KEY_OID {
            return Err(Error::PrivateKey);
        }
        let (tag, curve_oid, alg_tail) = der_tlv(alg_tail).ok_or(Error::Der)?;
        if tag != 0x06 || !alg_tail.is_empty() || curve_oid != P256_OID {
            return Err(Error::PrivateKey);
        }
        let (tag, private, rest) = der_tlv(rest).ok_or(Error::Der)?;
        if tag != 0x04 || !rest.is_empty() {
            return Err(Error::PrivateKey);
        }
        Self::from_sec1_der(private)
    }

    /// Derive the matching uncompressed SEC1 public key (`0x04 || x || y`).
    pub fn public_key_sec1(&self) -> [u8; 65] {
        let params = curve_params(Curve::P256);
        let scalar = BigUint::from_bytes_be(&*self.scalar);
        let point = point_mul(&scalar, &params.generator(), params);
        let (x, y) = point.affine(params).expect("nonzero scalar");
        let mut out = [0u8; 65];
        out[0] = 0x04;
        right_aligned(&x, &mut out[1..33]);
        right_aligned(&y, &mut out[33..65]);
        out
    }

    /// Export the fixed-width 32-byte private scalar in zeroizing storage.
    pub fn scalar_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(*self.scalar)
    }

    /// Raw P-256 ECDH shared point coordinates used by legacy ECIES-P256.
    /// The big-integer scalar multiplication is not claimed constant-time.
    pub fn diffie_hellman_xy(&self, public: &P256PublicKey) -> Result<([u8; 32], [u8; 32]), Error> {
        let params = curve_params(Curve::P256);
        let scalar = BigUint::from_bytes_be(&*self.scalar);
        let point = point_mul(&scalar, &public.point, params);
        let (x, y) = point.affine(params).ok_or(Error::PublicKey)?;
        let mut out_x = [0u8; 32];
        let mut out_y = [0u8; 32];
        right_aligned(&x, &mut out_x);
        right_aligned(&y, &mut out_y);
        Ok((out_x, out_y))
    }

    /// Serialize the key as SEC1 `ECPrivateKey` DER.
    pub fn to_sec1_der(&self) -> Zeroizing<Vec<u8>> {
        let public = self.public_key_sec1();
        let mut content = Vec::new();
        content.extend_from_slice(&der_tlv_owned(0x02, &[1]));
        content.extend_from_slice(&der_tlv_owned(0x04, &*self.scalar));
        content.extend_from_slice(&der_tlv_owned(0xa0, &der_tlv_owned(0x06, P256_OID)));
        let mut bits = vec![0u8];
        bits.extend_from_slice(&public);
        content.extend_from_slice(&der_tlv_owned(0xa1, &der_tlv_owned(0x03, &bits)));
        Zeroizing::new(der_tlv_owned(0x30, &content))
    }

    /// Deterministic RFC 6979 P-256/SHA-256 signature as raw `r || s`.
    pub fn sign_sha256_raw(&self, message: &[u8]) -> Result<[u8; 64], Error> {
        let params = curve_params(Curve::P256);
        let d = BigUint::from_bytes_be(&*self.scalar);
        let digest = Sha256::digest(message);
        let z = BigUint::from_bytes_be(&digest) % &params.n;
        let x_octets = &*self.scalar;
        let h1_octets = bits2octets(&digest, params);
        let mut v = [0x01u8; 32];
        let mut k = [0x00u8; 32];
        k = hmac_sha256(&k, &[&v, &[0x00], x_octets, &h1_octets]);
        v = hmac_sha256(&k, &[&v]);
        k = hmac_sha256(&k, &[&v, &[0x01], x_octets, &h1_octets]);
        v = hmac_sha256(&k, &[&v]);
        for _ in 0..64 {
            v = hmac_sha256(&k, &[&v]);
            let candidate = BigUint::from_bytes_be(&v);
            if candidate == BigUint::from(0u8) || candidate >= params.n {
                k = hmac_sha256(&k, &[&v, &[0x00]]);
                v = hmac_sha256(&k, &[&v]);
                continue;
            }
            let r_point = point_mul(&candidate, &params.generator(), params);
            let Some((x, _)) = r_point.affine(params) else {
                k = hmac_sha256(&k, &[&v, &[0x00]]);
                v = hmac_sha256(&k, &[&v]);
                continue;
            };
            let r = x % &params.n;
            if r == BigUint::from(0u8) {
                k = hmac_sha256(&k, &[&v, &[0x00]]);
                v = hmac_sha256(&k, &[&v]);
                continue;
            }
            let k_inv = candidate.modpow(&(&params.n - BigUint::from(2u8)), &params.n);
            let s = (k_inv * ((&z + &r * &d) % &params.n)) % &params.n;
            if s == BigUint::from(0u8) {
                k = hmac_sha256(&k, &[&v, &[0x00]]);
                v = hmac_sha256(&k, &[&v]);
                continue;
            }
            let mut out = [0u8; 64];
            right_aligned(&r, &mut out[..32]);
            right_aligned(&s, &mut out[32..]);
            return Ok(out);
        }
        Err(Error::Signature)
    }

    /// Deterministic P-256/SHA-256 signature encoded as DER.
    pub fn sign_sha256_der(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let raw = self.sign_sha256_raw(message)?;
        let r = BigUint::from_bytes_be(&raw[..32]);
        let s = BigUint::from_bytes_be(&raw[32..]);
        Ok(der_ecdsa_signature(&r, &s))
    }
}

fn right_aligned(value: &BigUint, output: &mut [u8]) {
    let bytes = value.to_bytes_be();
    let width = output.len();
    let start = width.saturating_sub(bytes.len());
    let source_start = bytes.len().saturating_sub(width);
    output[start..].copy_from_slice(&bytes[source_start..]);
}

fn bits2octets(digest: &[u8], params: &CurveParams) -> [u8; 32] {
    let z = BigUint::from_bytes_be(digest) % &params.n;
    let mut out = [0u8; 32];
    right_aligned(&z, &mut out);
    out
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC key length");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

fn der_tlv_owned(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    encode_der_len(content.len(), &mut out);
    out.extend_from_slice(content);
    out
}

fn encode_der_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
        return;
    }
    let bytes = len.to_be_bytes();
    let start = bytes
        .iter()
        .position(|b| *b != 0)
        .unwrap_or(bytes.len() - 1);
    let count = bytes.len() - start;
    out.push(0x80 | count as u8);
    out.extend_from_slice(&bytes[start..]);
}

/// DER-encode a raw ECDSA signature's `r` and `s` scalars.
pub fn der_ecdsa_signature(r: &BigUint, s: &BigUint) -> Vec<u8> {
    let integer = |value: &BigUint| {
        let bytes = value.to_bytes_be();
        let mut content = Vec::with_capacity(bytes.len() + 1);
        if bytes.first().is_some_and(|b| b & 0x80 != 0) {
            content.push(0);
        }
        content.extend_from_slice(&bytes);
        der_tlv_owned(0x02, &content)
    };
    let mut body = integer(r);
    body.extend_from_slice(&integer(s));
    der_tlv_owned(0x30, &body)
}

/// Parse a P-256 public key from SubjectPublicKeyInfo DER.
pub fn p256_public_key_from_spki(spki: &[u8]) -> Result<P256PublicKey, Error> {
    let (tag, seq, rest) = der_tlv(spki).ok_or(Error::Der)?;
    if tag != 0x30 || !rest.is_empty() {
        return Err(Error::Der);
    }
    let (tag, alg, rest) = der_tlv(seq).ok_or(Error::Der)?;
    if tag != 0x30 {
        return Err(Error::Der);
    }
    let (tag, oid, alg_tail) = der_tlv(alg).ok_or(Error::Der)?;
    if tag != 0x06 || oid != EC_PUBLIC_KEY_OID {
        return Err(Error::PublicKey);
    }
    let (tag, curve_oid, alg_tail) = der_tlv(alg_tail).ok_or(Error::Der)?;
    if tag != 0x06 || !alg_tail.is_empty() || curve_oid != P256_OID {
        return Err(Error::PublicKey);
    }
    let (tag, bits, rest) = der_tlv(rest).ok_or(Error::Der)?;
    if tag != 0x03 || !rest.is_empty() || bits.first() != Some(&0) {
        return Err(Error::Der);
    }
    P256PublicKey::from_sec1(&bits[1..])
}

/// Generic validated raw `x || y` public key for all I2P NIST curves.
#[derive(Clone)]
pub struct EcdsaPublicKey {
    curve: Curve,
    point: JacPoint,
    bytes: Vec<u8>,
}
impl std::fmt::Debug for EcdsaPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "EcdsaPublicKey({:?}, ..)", self.curve)
    }
}
impl EcdsaPublicKey {
    /// Parse an I2P raw `x || y` public key for `curve`, validating that both
    /// coordinates are in range and the point lies on the curve.
    pub fn from_raw(curve: Curve, bytes: &[u8]) -> Result<Self, Error> {
        let params = curve_params(curve);
        let expected = params.field_len * 2;
        if bytes.len() != expected {
            return Err(Error::PublicKey);
        }
        let x = BigUint::from_bytes_be(&bytes[..params.field_len]);
        let y = BigUint::from_bytes_be(&bytes[params.field_len..]);
        if x >= params.p || y >= params.p {
            return Err(Error::PublicKey);
        }
        let lhs = mod_mul(&y, &y, &params.p);
        let x2 = mod_mul(&x, &x, &params.p);
        let x3 = mod_mul(&x2, &x, &params.p);
        let ax = mod_mul(&params.a, &x, &params.p);
        let rhs = mod_add(&mod_add(&x3, &ax, &params.p), &params.b, &params.p);
        if lhs != rhs {
            return Err(Error::PublicKey);
        }
        Ok(Self {
            curve,
            point: JacPoint {
                x,
                y,
                z: BigUint::from(1u8),
            },
            bytes: bytes.to_vec(),
        })
    }
    /// Return the curve this key belongs to.
    pub fn curve(&self) -> Curve {
        self.curve
    }
    /// Borrow the raw `x || y` bytes supplied at construction.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
    /// Verify a fixed-width raw `r || s` signature using the curve-matched SHA-2
    /// digest. Wrong lengths and invalid signatures return `false`.
    pub fn verify_raw(&self, message: &[u8], signature: &[u8]) -> bool {
        let params = curve_params(self.curve);
        if signature.len() != params.order_len * 2 {
            return false;
        }
        let (r, s) = raw_signature_components(signature, params.order_len);
        let digest = self.curve.digest(message);
        verify_point(self.curve, &self.point, &digest, &r, &s)
    }
}

/// Legacy I2P ECDSA private scalar for P-256/P-384/P-521 identities.
pub struct EcdsaPrivateKey {
    curve: Curve,
    scalar: Zeroizing<Vec<u8>>,
}
impl std::fmt::Debug for EcdsaPrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "EcdsaPrivateKey({:?}, ..)", self.curve)
    }
}
impl EcdsaPrivateKey {
    /// Import a big-endian scalar of at most the curve's width (shorter values
    /// are left-padded with zero). Rejects zero and values `>= n`.
    pub fn from_scalar_bytes(curve: Curve, bytes: &[u8]) -> Result<Self, Error> {
        let width = curve.scalar_len();
        if bytes.is_empty() || bytes.len() > width {
            return Err(Error::KeyRange);
        }
        let mut scalar = Zeroizing::new(vec![0u8; width]);
        scalar[width - bytes.len()..].copy_from_slice(bytes);
        let value = BigUint::from_bytes_be(&scalar);
        let params = curve_params(curve);
        if value == BigUint::from(0u8) || value >= params.n {
            return Err(Error::KeyRange);
        }
        Ok(Self { curve, scalar })
    }
    /// Generate a private scalar from OS entropy, rejecting samples outside
    /// `0 < d < n`. Returns [`Error::KeyRange`] if entropy or sampling fails.
    pub fn generate(curve: Curve) -> Result<Self, Error> {
        let width = curve.scalar_len();
        let limit = &curve_params(curve).n;
        let excess = width * 8 - limit.bits() as usize;
        for _ in 0..256 {
            let mut bytes = Zeroizing::new(vec![0u8; width]);
            getrandom::getrandom(&mut bytes).map_err(|_| Error::KeyRange)?;
            if excess > 0 {
                bytes[0] &= 0xffu8 >> excess;
            }
            let value = BigUint::from_bytes_be(&bytes);
            if value != BigUint::from(0u8) && value < *limit {
                return Ok(Self {
                    curve,
                    scalar: bytes,
                });
            }
        }
        Err(Error::KeyRange)
    }
    /// Return the curve this key belongs to.
    pub fn curve(&self) -> Curve {
        self.curve
    }
    /// Export the fixed-width scalar in zeroizing storage.
    pub fn scalar_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.scalar.to_vec())
    }
    /// Derive the matching public key in I2P raw `x || y` form.
    pub fn public_key(&self) -> EcdsaPublicKey {
        let params = curve_params(self.curve);
        let scalar = BigUint::from_bytes_be(&self.scalar);
        let point = point_mul(&scalar, &params.generator(), params);
        let (x, y) = point.affine(params).expect("nonzero scalar");
        let mut bytes = vec![0u8; self.curve.raw_public_key_len()];
        right_aligned(&x, &mut bytes[..params.field_len]);
        right_aligned(&y, &mut bytes[params.field_len..]);
        EcdsaPublicKey {
            curve: self.curve,
            point,
            bytes,
        }
    }
    /// Deterministic RFC 6979 raw fixed-width `r || s` signature.
    pub fn sign_raw(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let curve = self.curve;
        let params = curve_params(curve);
        let d = BigUint::from_bytes_be(&self.scalar);
        let digest = curve.digest(message);
        let z = BigUint::from_bytes_be(&digest) % &params.n;
        let hlen = curve.hash_len();
        let order_len = params.order_len;
        let x_octets = &self.scalar[..];
        let h1_octets = bits2octets_generic(&digest, params);
        let mut v = vec![0x01u8; hlen];
        let mut k = vec![0x00u8; hlen];
        k = curve.hmac(&k, &[&v, &[0x00], x_octets, &h1_octets]);
        v = curve.hmac(&k, &[&v]);
        k = curve.hmac(&k, &[&v, &[0x01], x_octets, &h1_octets]);
        v = curve.hmac(&k, &[&v]);
        for _ in 0..128 {
            let mut t = Vec::with_capacity(hlen * 2);
            while t.len() * 8 < params.n.bits() as usize {
                v = curve.hmac(&k, &[&v]);
                t.extend_from_slice(&v);
            }
            let candidate = bits2int_generic(&t, params.n.bits() as usize);
            if candidate != BigUint::from(0u8) && candidate < params.n {
                let r_point = point_mul(&candidate, &params.generator(), params);
                if let Some((x, _)) = r_point.affine(params) {
                    let r = x % &params.n;
                    if r != BigUint::from(0u8) {
                        let k_inv = candidate.modpow(&(&params.n - BigUint::from(2u8)), &params.n);
                        let s = (k_inv * ((&z + &r * &d) % &params.n)) % &params.n;
                        if s != BigUint::from(0u8) {
                            let mut out = vec![0u8; order_len * 2];
                            right_aligned(&r, &mut out[..order_len]);
                            right_aligned(&s, &mut out[order_len..]);
                            return Ok(out);
                        }
                    }
                }
            }
            k = curve.hmac(&k, &[&v, &[0x00]]);
            v = curve.hmac(&k, &[&v]);
        }
        Err(Error::Signature)
    }
}

fn bits2int_generic(bytes: &[u8], qlen: usize) -> BigUint {
    let value = BigUint::from_bytes_be(bytes);
    let bit_len = bytes.len() * 8;
    if bit_len > qlen {
        value >> (bit_len - qlen)
    } else {
        value
    }
}

fn bits2octets_generic(digest: &[u8], params: &CurveParams) -> Vec<u8> {
    let z = BigUint::from_bytes_be(digest) % &params.n;
    let mut out = vec![0u8; params.order_len];
    right_aligned(&z, &mut out);
    out
}

/// Verify a raw fixed-width `r || s` signature against a raw `x || y` key.
pub fn verify_raw(curve: Curve, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    EcdsaPublicKey::from_raw(curve, public_key).is_ok_and(|key| key.verify_raw(message, signature))
}
