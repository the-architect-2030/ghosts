//! Pure-Rust TLS 1.3/1.2 reseed transport using rustls with a local CryptoProvider
//! composed from RustCrypto/dalek primitives (no ring/aws-lc/native library).
use ghosts_core::{
    compression::gunzip,
    http::{BodyFraming, HttpLimits, Response as HttpResponseParser, merge_chunked},
};
use ghosts_netdb::reseed::{
    FetchPolicy, HttpResponse, MAX_RESEED_CONTENT, ReseedError, ReseedTransport, fetch_https_su3,
    pem_der_blocks,
};
use hmac::{Hmac, Mac};
use num_bigint::BigUint;
use rustls::{
    CipherSuite, CipherSuiteCommon, ClientConfig, ClientConnection, ConnectionTrafficSecrets,
    ContentType, Error as RustlsError, NamedGroup, PeerMisbehaved, ProtocolVersion, RootCertStore,
    ServerConfig, SignatureAlgorithm, SignatureScheme, StreamOwned, SupportedCipherSuite,
    Tls12CipherSuite, Tls13CipherSuite,
    crypto::{
        ActiveKeyExchange, CryptoProvider, GetRandomFailed, KeyExchangeAlgorithm, KeyProvider,
        SecureRandom, SharedSecret, SupportedKxGroup, WebPkiSupportedAlgorithms,
        cipher::{
            AeadKey, InboundOpaqueMessage, Iv, KeyBlockShape, MessageDecrypter, MessageEncrypter,
            Nonce, PrefixedPayload, Tls12AeadAlgorithm, Tls13AeadAlgorithm,
            UnsupportedOperationError, make_tls12_aad, make_tls13_aad,
        },
        hash::{Context, Hash, HashAlgorithm, Output},
        hmac::{Hmac as HmacTrait, Key as HmacKey, Tag as HmacTag},
        tls12::PrfUsingHmac,
        tls13::HkdfUsingHmac,
    },
    pki_types::{
        AlgorithmIdentifier, CertificateDer, InvalidSignature, PrivateKeyDer, ServerName,
        SignatureVerificationAlgorithm, alg_id,
    },
    sign::{CertifiedKey, Signer, SigningKey, SingleCertAndKey},
};
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::{
    io::{Read, Write},
    net::TcpStream,
    sync::{Arc, OnceLock},
    time::Duration,
};
use zeroize::Zeroize;

const MAX_HEADER: usize = 64 * 1024;
const MAX_CHUNK: usize = 4 * 1024 * 1024;

fn http_limits() -> HttpLimits {
    HttpLimits {
        max_header_bytes: MAX_HEADER,
        max_headers: 128,
        max_chunk: MAX_CHUNK,
        max_body: MAX_RESEED_CONTENT,
    }
}

fn length_framed_response_complete(bytes: &[u8]) -> bool {
    let Ok(Some((response, header_len))) = HttpResponseParser::parse(bytes, &http_limits()) else {
        return false;
    };
    match response.framing() {
        Ok(BodyFraming::Length(len)) => {
            usize::try_from(len).is_ok_and(|len| bytes.len() >= header_len.saturating_add(len))
        }
        _ => false,
    }
}

#[derive(Clone, Copy, Debug)]
enum HashKind {
    Sha256,
    Sha384,
    Sha512,
}
impl HashKind {
    fn len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }
    fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(data).to_vec(),
            Self::Sha384 => Sha384::digest(data).to_vec(),
            Self::Sha512 => Sha512::digest(data).to_vec(),
        }
    }
    fn pkcs1_prefix(self) -> &'static [u8] {
        match self {
            Self::Sha256 => &[
                0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x01, 0x05, 0x00, 0x04, 0x20,
            ],
            Self::Sha384 => &[
                0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x02, 0x05, 0x00, 0x04, 0x30,
            ],
            Self::Sha512 => &[
                0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x03, 0x05, 0x00, 0x04, 0x40,
            ],
        }
    }
}

struct HashCtx {
    inner: HashInner,
}
enum HashInner {
    Sha256(Sha256),
    Sha384(Sha384),
    Sha512(Sha512),
}
impl HashInner {
    fn update(&mut self, data: &[u8]) {
        match self {
            Self::Sha256(v) => v.update(data),
            Self::Sha384(v) => v.update(data),
            Self::Sha512(v) => v.update(data),
        }
    }
    fn finish(self) -> Vec<u8> {
        match self {
            Self::Sha256(v) => v.finalize().to_vec(),
            Self::Sha384(v) => v.finalize().to_vec(),
            Self::Sha512(v) => v.finalize().to_vec(),
        }
    }
    fn fork(&self) -> Self {
        match self {
            Self::Sha256(v) => Self::Sha256(v.clone()),
            Self::Sha384(v) => Self::Sha384(v.clone()),
            Self::Sha512(v) => Self::Sha512(v.clone()),
        }
    }
}
impl Context for HashCtx {
    fn fork_finish(&self) -> Output {
        Output::new(&self.inner.fork().finish())
    }
    fn fork(&self) -> Box<dyn Context> {
        Box::new(Self {
            inner: self.inner.fork(),
        })
    }
    fn finish(self: Box<Self>) -> Output {
        Output::new(&self.inner.finish())
    }
    fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }
}
macro_rules! hash_impl {
    ($name:ident, $inner:ident, $alg:ident) => {
        #[derive(Debug)]
        struct $name;
        impl Hash for $name {
            fn start(&self) -> Box<dyn Context> {
                Box::new(HashCtx {
                    inner: HashInner::$inner($inner::new()),
                })
            }
            fn hash(&self, data: &[u8]) -> Output {
                Output::new(&$inner::digest(data))
            }
            fn output_len(&self) -> usize {
                <$inner as Digest>::output_size()
            }
            fn algorithm(&self) -> HashAlgorithm {
                HashAlgorithm::$alg
            }
        }
    };
}
hash_impl!(Sha256Hash, Sha256, SHA256);
static SHA256: Sha256Hash = Sha256Hash;

struct HmacKeyImpl {
    key: Vec<u8>,
    kind: HashKind,
}
impl Drop for HmacKeyImpl {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}
fn hmac_sign_concat(
    kind: HashKind,
    key: &[u8],
    first: &[u8],
    middle: &[&[u8]],
    last: &[u8],
) -> Vec<u8> {
    macro_rules! run {
        ($ty:ty) => {{
            let mut mac = <Hmac<$ty> as Mac>::new_from_slice(key).expect("HMAC key length");
            mac.update(first);
            for chunk in middle {
                mac.update(chunk);
            }
            mac.update(last);
            mac.finalize().into_bytes().to_vec()
        }};
    }
    match kind {
        HashKind::Sha256 => run!(Sha256),
        HashKind::Sha384 => run!(Sha384),
        HashKind::Sha512 => run!(Sha512),
    }
}
impl HmacKey for HmacKeyImpl {
    fn sign_concat(&self, first: &[u8], middle: &[&[u8]], last: &[u8]) -> HmacTag {
        HmacTag::new(&hmac_sign_concat(self.kind, &self.key, first, middle, last))
    }
    fn tag_len(&self) -> usize {
        self.kind.len()
    }
}
struct HmacImpl(HashKind);
impl HmacTrait for HmacImpl {
    fn with_key(&self, key: &[u8]) -> Box<dyn HmacKey> {
        Box::new(HmacKeyImpl {
            key: key.to_vec(),
            kind: self.0,
        })
    }
    fn hash_output_len(&self) -> usize {
        self.0.len()
    }
}
static HMAC_SHA256: HmacImpl = HmacImpl(HashKind::Sha256);
static HKDF_SHA256: HkdfUsingHmac<'static> = HkdfUsingHmac(&HMAC_SHA256);

#[derive(Debug)]
struct SystemRandom;
impl SecureRandom for SystemRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        getrandom::getrandom(buf).map_err(|_| GetRandomFailed)
    }
}
static SYSTEM_RANDOM: SystemRandom = SystemRandom;

#[derive(Debug)]
struct NoPrivateKeys;
impl KeyProvider for NoPrivateKeys {
    fn load_private_key(
        &self,
        _key_der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn SigningKey>, RustlsError> {
        Err(RustlsError::General(
            "client TLS provider has no private keys".into(),
        ))
    }
}
static NO_PRIVATE_KEYS: NoPrivateKeys = NoPrivateKeys;

// --- X25519 key exchange ---------------------------------------------------
struct X25519Exchange {
    private: ghosts_crypto::modern::x25519::X25519Private,
    public: [u8; 32],
}
impl std::fmt::Debug for X25519Exchange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("X25519Exchange")
    }
}
#[derive(Debug)]
struct X25519Group;
impl SupportedKxGroup for X25519Group {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, RustlsError> {
        let private = ghosts_crypto::modern::x25519::X25519Private::generate()
            .map_err(|_| GetRandomFailed)?;
        let public = *private.public_key().as_bytes();
        Ok(Box::new(X25519Exchange { private, public }))
    }
    fn name(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}
impl ActiveKeyExchange for X25519Exchange {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, RustlsError> {
        if peer_pub_key.len() != 32 {
            return Err(PeerMisbehaved::InvalidKeyShare.into());
        }
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(peer_pub_key);
        let peer = ghosts_crypto::modern::x25519::X25519Public::from_bytes(bytes);
        let secret = self
            .private
            .diffie_hellman(&peer)
            .ok_or(PeerMisbehaved::InvalidKeyShare)?;
        Ok(SharedSecret::from(secret.as_bytes().as_slice()))
    }
    fn group(&self) -> NamedGroup {
        NamedGroup::X25519
    }
    fn pub_key(&self) -> &[u8] {
        &self.public
    }
}
static X25519: X25519Group = X25519Group;

// --- TLS 1.3 ChaCha20-Poly1305 ---------------------------------------------
struct ChaChaAead;
struct ChaChaEncrypter {
    cipher: chacha20poly1305::ChaCha20Poly1305,
    iv: [u8; 12],
}
struct ChaChaDecrypter {
    cipher: chacha20poly1305::ChaCha20Poly1305,
    iv: [u8; 12],
}
fn tls_nonce(iv: &[u8; 12], seq: u64) -> [u8; 12] {
    let tls_nonce = Nonce::new(&Iv::from(*iv), seq);
    tls_nonce.0
}
impl MessageEncrypter for ChaChaEncrypter {
    fn encrypt(
        &mut self,
        msg: rustls::crypto::cipher::OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<rustls::crypto::cipher::OutboundOpaqueMessage, RustlsError> {
        use chacha20poly1305::aead::AeadInPlace;
        let total_len = self.encrypted_payload_len(msg.payload.len());
        let mut payload = PrefixedPayload::with_capacity(total_len);
        payload.extend_from_chunks(&msg.payload);
        payload.extend_from_slice(&msg.typ.to_array());
        let nonce = tls_nonce(&self.iv, seq);
        let aad = make_tls13_aad(total_len);
        let tag = self
            .cipher
            .encrypt_in_place_detached(
                chacha20poly1305::Nonce::from_slice(&nonce),
                &aad,
                payload.as_mut(),
            )
            .map_err(|_| RustlsError::EncryptError)?;
        payload.extend_from_slice(tag.as_slice());
        Ok(rustls::crypto::cipher::OutboundOpaqueMessage::new(
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_2,
            payload,
        ))
    }
    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + 1 + 16
    }
}
impl MessageDecrypter for ChaChaDecrypter {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<rustls::crypto::cipher::InboundPlainMessage<'a>, RustlsError> {
        use chacha20poly1305::aead::AeadInPlace;
        if msg.payload.len() < 16 {
            return Err(RustlsError::DecryptError);
        }
        let nonce = tls_nonce(&self.iv, seq);
        let aad = make_tls13_aad(msg.payload.len());
        let plain_len = {
            let payload = &mut msg.payload;
            let split = payload.len() - 16;
            let (ciphertext, tag_bytes) = payload.split_at_mut(split);
            let tag = chacha20poly1305::Tag::from_slice(tag_bytes);
            self.cipher
                .decrypt_in_place_detached(
                    chacha20poly1305::Nonce::from_slice(&nonce),
                    &aad,
                    ciphertext,
                    tag,
                )
                .map_err(|_| RustlsError::DecryptError)?;
            split
        };
        msg.payload.truncate(plain_len);
        msg.into_tls13_unpadded_message()
    }
}
impl Tls13AeadAlgorithm for ChaChaAead {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        use chacha20poly1305::KeyInit;
        let key = chacha20poly1305::Key::from_slice(key.as_ref());
        let mut iv_bytes = [0u8; 12];
        iv_bytes.copy_from_slice(iv.as_ref());
        Box::new(ChaChaEncrypter {
            cipher: chacha20poly1305::ChaCha20Poly1305::new(key),
            iv: iv_bytes,
        })
    }
    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        use chacha20poly1305::KeyInit;
        let key = chacha20poly1305::Key::from_slice(key.as_ref());
        let mut iv_bytes = [0u8; 12];
        iv_bytes.copy_from_slice(iv.as_ref());
        Box::new(ChaChaDecrypter {
            cipher: chacha20poly1305::ChaCha20Poly1305::new(key),
            iv: iv_bytes,
        })
    }
    fn key_len(&self) -> usize {
        32
    }
    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        let _ = (key, iv);
        Err(UnsupportedOperationError)
    }
}
static CHACHA_AEAD: ChaChaAead = ChaChaAead;
static TLS13_CHACHA: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        hash_provider: &SHA256,
        confidentiality_limit: u64::MAX,
    },
    hkdf_provider: &HKDF_SHA256,
    aead_alg: &CHACHA_AEAD,
    quic: None,
};

// --- TLS 1.2 ChaCha20-Poly1305 (RFC 7905) ---------------------------------
struct Tls12ChaCha;
struct Tls12Encrypter {
    cipher: chacha20poly1305::ChaCha20Poly1305,
    iv: [u8; 12],
}
struct Tls12Decrypter {
    cipher: chacha20poly1305::ChaCha20Poly1305,
    iv: [u8; 12],
}
impl Tls12AeadAlgorithm for Tls12ChaCha {
    fn decrypter(&self, dec_key: AeadKey, iv: &[u8]) -> Box<dyn MessageDecrypter> {
        use chacha20poly1305::KeyInit;
        let key = chacha20poly1305::Key::from_slice(dec_key.as_ref());
        Box::new(Tls12Decrypter {
            cipher: chacha20poly1305::ChaCha20Poly1305::new(key),
            iv: iv.try_into().expect("fixed iv length"),
        })
    }
    fn encrypter(
        &self,
        enc_key: AeadKey,
        write_iv: &[u8],
        _explicit: &[u8],
    ) -> Box<dyn MessageEncrypter> {
        use chacha20poly1305::KeyInit;
        let key = chacha20poly1305::Key::from_slice(enc_key.as_ref());
        Box::new(Tls12Encrypter {
            cipher: chacha20poly1305::ChaCha20Poly1305::new(key),
            iv: write_iv.try_into().expect("fixed iv length"),
        })
    }
    fn key_block_shape(&self) -> KeyBlockShape {
        KeyBlockShape {
            enc_key_len: 32,
            fixed_iv_len: 12,
            explicit_nonce_len: 0,
        }
    }
    fn extract_keys(
        &self,
        key: AeadKey,
        write_iv: &[u8],
        _explicit: &[u8],
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        let iv: [u8; 12] = write_iv.try_into().map_err(|_| UnsupportedOperationError)?;
        Ok(ConnectionTrafficSecrets::Chacha20Poly1305 {
            key,
            iv: Iv::new(iv),
        })
    }
    fn fips(&self) -> bool {
        false
    }
}
impl MessageEncrypter for Tls12Encrypter {
    fn encrypt(
        &mut self,
        msg: rustls::crypto::cipher::OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<rustls::crypto::cipher::OutboundOpaqueMessage, RustlsError> {
        use chacha20poly1305::aead::AeadInPlace;
        let total_len = self.encrypted_payload_len(msg.payload.len());
        let mut payload = PrefixedPayload::with_capacity(total_len);
        payload.extend_from_chunks(&msg.payload);
        let nonce = tls_nonce(&self.iv, seq);
        let aad = make_tls12_aad(seq, msg.typ, msg.version, msg.payload.len());
        let tag = self
            .cipher
            .encrypt_in_place_detached(
                chacha20poly1305::Nonce::from_slice(&nonce),
                &aad,
                payload.as_mut(),
            )
            .map_err(|_| RustlsError::EncryptError)?;
        payload.extend_from_slice(tag.as_slice());
        Ok(rustls::crypto::cipher::OutboundOpaqueMessage::new(
            msg.typ,
            msg.version,
            payload,
        ))
    }
    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + 16
    }
}
impl MessageDecrypter for Tls12Decrypter {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<rustls::crypto::cipher::InboundPlainMessage<'a>, RustlsError> {
        use chacha20poly1305::aead::AeadInPlace;
        if msg.payload.len() < 16 {
            return Err(RustlsError::DecryptError);
        }
        let nonce = tls_nonce(&self.iv, seq);
        let aad = make_tls12_aad(seq, msg.typ, msg.version, msg.payload.len() - 16);
        let plain_len = {
            let payload = &mut msg.payload;
            let split = payload.len() - 16;
            let (ciphertext, tag_bytes) = payload.split_at_mut(split);
            let tag = chacha20poly1305::Tag::from_slice(tag_bytes);
            self.cipher
                .decrypt_in_place_detached(
                    chacha20poly1305::Nonce::from_slice(&nonce),
                    &aad,
                    ciphertext,
                    tag,
                )
                .map_err(|_| RustlsError::DecryptError)?;
            ciphertext.len()
        };
        msg.payload.truncate(plain_len);
        Ok(msg.into_plain_message())
    }
}
static TLS12_CHACHA_AEAD: Tls12ChaCha = Tls12ChaCha;
static TLS12_RSA_SCHEMES: &[SignatureScheme] = &[
    SignatureScheme::RSA_PSS_SHA512,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PKCS1_SHA512,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PKCS1_SHA256,
];
static TLS12_ECDSA_SCHEMES: &[SignatureScheme] = &[
    SignatureScheme::ECDSA_NISTP521_SHA512,
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::ECDSA_NISTP256_SHA256,
];
static TLS12_ECDHE_RSA_CHACHA: Tls12CipherSuite = Tls12CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        hash_provider: &SHA256,
        confidentiality_limit: u64::MAX,
    },
    prf_provider: &PrfUsingHmac(&HMAC_SHA256),
    kx: KeyExchangeAlgorithm::ECDHE,
    sign: TLS12_RSA_SCHEMES,
    aead_alg: &TLS12_CHACHA_AEAD,
};
static TLS12_ECDHE_ECDSA_CHACHA: Tls12CipherSuite = Tls12CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        hash_provider: &SHA256,
        confidentiality_limit: u64::MAX,
    },
    prf_provider: &PrfUsingHmac(&HMAC_SHA256),
    kx: KeyExchangeAlgorithm::ECDHE,
    sign: TLS12_ECDSA_SCHEMES,
    aead_alg: &TLS12_CHACHA_AEAD,
};

// --- Signature verification (RSA PKCS#1/PSS) -------------------------------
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
fn parse_rsa_public_key(public_key: &[u8]) -> Option<(BigUint, BigUint, usize)> {
    let (tag, seq, rest) = der_tlv(public_key)?;
    if tag != 0x30 || !rest.is_empty() {
        return None;
    }
    let (tag, modulus, rest) = der_tlv(seq)?;
    if tag != 0x02 {
        return None;
    }
    let (tag, exponent, rest) = der_tlv(rest)?;
    if tag != 0x02 || !rest.is_empty() {
        return None;
    }
    if modulus.first().is_some_and(|b| b & 0x80 != 0)
        || exponent.first().is_some_and(|b| b & 0x80 != 0)
    {
        return None;
    }
    let modulus = modulus.strip_prefix(&[0]).unwrap_or(modulus);
    let exponent = exponent.strip_prefix(&[0]).unwrap_or(exponent);
    if modulus.is_empty() || exponent.is_empty() || modulus.len() > 1024 || exponent.len() > 8 {
        return None;
    }
    let n = BigUint::from_bytes_be(modulus);
    let e = BigUint::from_bytes_be(exponent);
    let bits = n.bits();
    if !(2048..=8192).contains(&bits) || e < BigUint::from(3u8) || !e.bit(0) {
        return None;
    }
    Some((n, e, bits as usize))
}
fn rsa_recover(public_key: &[u8], signature: &[u8]) -> Option<(Vec<u8>, usize)> {
    let (n, e, bits) = parse_rsa_public_key(public_key)?;
    let k = n.to_bytes_be().len();
    if signature.len() != k {
        return None;
    }
    let value = BigUint::from_bytes_be(signature);
    if value >= n {
        return None;
    }
    let recovered = value.modpow(&e, &n).to_bytes_be();
    if recovered.len() > k {
        return None;
    }
    let mut em = vec![0u8; k];
    em[k - recovered.len()..].copy_from_slice(&recovered);
    Some((em, bits.saturating_sub(1)))
}
#[derive(Clone, Copy, Debug)]
struct RsaSignatureAlg {
    kind: HashKind,
    pss: bool,
    signature_alg_id: AlgorithmIdentifier,
}
impl SignatureVerificationAlgorithm for RsaSignatureAlg {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let digest = self.kind.digest(message);
        if self.pss {
            let (em, em_bits) = rsa_recover(public_key, signature).ok_or(InvalidSignature)?;
            let em_len = em_bits.div_ceil(8);
            if em_len > em.len() || em_len == 0 {
                return Err(InvalidSignature);
            }
            if em[..em.len() - em_len].iter().any(|&b| b != 0) {
                return Err(InvalidSignature);
            }
            let em = &em[em.len() - em_len..];
            if em[em_len - 1] != 0xbc {
                return Err(InvalidSignature);
            }
            let hlen = self.kind.len();
            if em_len < hlen + 2 {
                return Err(InvalidSignature);
            }
            let db_len = em_len - hlen - 1;
            let masked_db = &em[..db_len];
            let h = &em[db_len..db_len + hlen];
            let mut db = vec![0u8; db_len];
            let mask = mgf1(self.kind, h, db_len);
            for i in 0..db_len {
                db[i] = masked_db[i] ^ mask[i];
            }
            let top_bits = em_len * 8 - em_bits;
            if top_bits > 0 {
                db[0] &= 0xffu8 >> top_bits;
            }
            let Some(separator) = db.iter().position(|&b| b != 0) else {
                return Err(InvalidSignature);
            };
            if db[separator] != 1 {
                return Err(InvalidSignature);
            }
            let salt = &db[separator + 1..];
            let mut m_prime = vec![0u8; 8];
            m_prime.extend_from_slice(&self.kind.digest(message));
            m_prime.extend_from_slice(salt);
            let h_prime = self.kind.digest(&m_prime);
            if h != h_prime.as_slice() {
                return Err(InvalidSignature);
            }
            Ok(())
        } else {
            let (em, _) = rsa_recover(public_key, signature).ok_or(InvalidSignature)?;
            let prefix = self.kind.pkcs1_prefix();
            let k = em.len();
            if k < prefix.len() + digest.len() + 11 {
                return Err(InvalidSignature);
            }
            let mut expected = Vec::with_capacity(k);
            expected.extend_from_slice(&[0, 1]);
            expected.resize(k - prefix.len() - digest.len() - 1, 0xff);
            expected.push(0);
            expected.extend_from_slice(prefix);
            expected.extend_from_slice(&digest);
            if em != expected {
                return Err(InvalidSignature);
            }
            Ok(())
        }
    }
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::RSA_ENCRYPTION
    }
    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.signature_alg_id
    }
}
fn mgf1(kind: HashKind, seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + kind.len());
    let mut counter = 0u32;
    while out.len() < len {
        let mut input = Vec::with_capacity(seed.len() + 4);
        input.extend_from_slice(seed);
        input.extend_from_slice(&counter.to_be_bytes());
        out.extend_from_slice(&kind.digest(&input));
        counter = counter.wrapping_add(1);
    }
    out.truncate(len);
    out
}
const RSA_PKCS1_SHA256_ABSENT: &[u8; 13] = &[
    0x30, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b,
];
const RSA_PKCS1_SHA384_ABSENT: &[u8; 13] = &[
    0x30, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c,
];
const RSA_PKCS1_SHA512_ABSENT: &[u8; 13] = &[
    0x30, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d,
];
// --- ECDSA P-256/P-384/P-521 public-key verification ------------------------
#[derive(Clone, Copy, Debug)]
enum CurveKind {
    P256,
    P384,
    P521,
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
}
fn curve_params(kind: CurveKind) -> &'static CurveParams {
    static P256: OnceLock<CurveParams> = OnceLock::new();
    static P384: OnceLock<CurveParams> = OnceLock::new();
    static P521: OnceLock<CurveParams> = OnceLock::new();
    match kind {
        CurveKind::P256 => P256.get_or_init(|| {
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
        CurveKind::P384 => P384.get_or_init(|| {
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
        CurveKind::P521 => P521.get_or_init(|| {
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
fn parse_ecdsa_public_key(kind: CurveKind, public_key: &[u8]) -> Option<JacPoint> {
    let params = curve_params(kind);
    let expected = 1usize.checked_add(params.field_len.checked_mul(2)?)?;
    if public_key.len() != expected || public_key[0] != 0x04 {
        return None;
    }
    let x = BigUint::from_bytes_be(&public_key[1..1 + params.field_len]);
    let y = BigUint::from_bytes_be(&public_key[1 + params.field_len..]);
    if x >= params.p || y >= params.p {
        return None;
    }
    let lhs = mod_mul(&y, &y, &params.p);
    let x2 = mod_mul(&x, &x, &params.p);
    let x3 = mod_mul(&x2, &x, &params.p);
    let ax = mod_mul(&params.a, &x, &params.p);
    let rhs = mod_add(&mod_add(&x3, &ax, &params.p), &params.b, &params.p);
    if lhs != rhs {
        return None;
    }
    Some(JacPoint {
        x,
        y,
        z: BigUint::from(1u8),
    })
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
fn verify_ecdsa(
    kind: CurveKind,
    digest_kind: HashKind,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), InvalidSignature> {
    let params = curve_params(kind);
    let public_point = parse_ecdsa_public_key(kind, public_key).ok_or(InvalidSignature)?;
    let (r, s) = parse_ecdsa_signature(signature, params.order_len).ok_or(InvalidSignature)?;
    if r >= params.n || s >= params.n {
        return Err(InvalidSignature);
    }
    let digest = digest_kind.digest(message);
    let digest_bytes = if digest.len() > params.order_len {
        &digest[..params.order_len]
    } else {
        &digest[..]
    };
    let z = BigUint::from_bytes_be(digest_bytes) % &params.n;
    let n_minus_2 = &params.n - BigUint::from(2u8);
    let w = s.modpow(&n_minus_2, &params.n);
    let u1 = (&z * &w) % &params.n;
    let u2 = (&r * &w) % &params.n;
    let generator = JacPoint {
        x: params.gx.clone(),
        y: params.gy.clone(),
        z: BigUint::from(1u8),
    };
    let p1 = point_mul(&u1, &generator, params);
    let p2 = point_mul(&u2, &public_point, params);
    let sum = point_add(&p1, &p2, params);
    if sum.is_infinity() {
        return Err(InvalidSignature);
    }
    let p_minus_2 = &params.p - BigUint::from(2u8);
    let z_inv = sum.z.modpow(&p_minus_2, &params.p);
    let z_inv2 = mod_mul(&z_inv, &z_inv, &params.p);
    let x = mod_mul(&sum.x, &z_inv2, &params.p);
    if (x % &params.n) == r {
        Ok(())
    } else {
        Err(InvalidSignature)
    }
}

#[derive(Clone, Copy, Debug)]
struct EcdsaAlg {
    curve: CurveKind,
    hash: HashKind,
    public_alg_id: AlgorithmIdentifier,
    signature_alg_id: AlgorithmIdentifier,
}
impl SignatureVerificationAlgorithm for EcdsaAlg {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        verify_ecdsa(self.curve, self.hash, public_key, message, signature)
    }
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.public_alg_id
    }
    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.signature_alg_id
    }
}
static ECDSA_P256_SHA256_ALG: EcdsaAlg = EcdsaAlg {
    curve: CurveKind::P256,
    hash: HashKind::Sha256,
    public_alg_id: alg_id::ECDSA_P256,
    signature_alg_id: alg_id::ECDSA_SHA256,
};
static ECDSA_P384_SHA384_ALG: EcdsaAlg = EcdsaAlg {
    curve: CurveKind::P384,
    hash: HashKind::Sha384,
    public_alg_id: alg_id::ECDSA_P384,
    signature_alg_id: alg_id::ECDSA_SHA384,
};
static ECDSA_P521_SHA512_ALG: EcdsaAlg = EcdsaAlg {
    curve: CurveKind::P521,
    hash: HashKind::Sha512,
    public_alg_id: alg_id::ECDSA_P521,
    signature_alg_id: alg_id::ECDSA_SHA512,
};

#[derive(Debug)]
struct Ed25519Alg;
impl SignatureVerificationAlgorithm for Ed25519Alg {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let public_key: [u8; 32] = public_key.try_into().map_err(|_| InvalidSignature)?;
        let signature: [u8; 64] = signature.try_into().map_err(|_| InvalidSignature)?;
        let key = ghosts_crypto::modern::ed25519::Ed25519Public::from_bytes(&public_key)
            .map_err(|_| InvalidSignature)?;
        if key.verify_strict(message, &signature) {
            Ok(())
        } else {
            Err(InvalidSignature)
        }
    }
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ED25519
    }
    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ED25519
    }
}
static ED25519_ALG: Ed25519Alg = Ed25519Alg;
static RSA_PKCS1_SHA256_ALG: RsaSignatureAlg = RsaSignatureAlg {
    kind: HashKind::Sha256,
    pss: false,
    signature_alg_id: alg_id::RSA_PKCS1_SHA256,
};
static RSA_PKCS1_SHA384_ALG: RsaSignatureAlg = RsaSignatureAlg {
    kind: HashKind::Sha384,
    pss: false,
    signature_alg_id: alg_id::RSA_PKCS1_SHA384,
};
static RSA_PKCS1_SHA512_ALG: RsaSignatureAlg = RsaSignatureAlg {
    kind: HashKind::Sha512,
    pss: false,
    signature_alg_id: alg_id::RSA_PKCS1_SHA512,
};
static RSA_PKCS1_SHA256_ABSENT_ALG: RsaSignatureAlg = RsaSignatureAlg {
    kind: HashKind::Sha256,
    pss: false,
    signature_alg_id: AlgorithmIdentifier::from_slice(RSA_PKCS1_SHA256_ABSENT),
};
static RSA_PKCS1_SHA384_ABSENT_ALG: RsaSignatureAlg = RsaSignatureAlg {
    kind: HashKind::Sha384,
    pss: false,
    signature_alg_id: AlgorithmIdentifier::from_slice(RSA_PKCS1_SHA384_ABSENT),
};
static RSA_PKCS1_SHA512_ABSENT_ALG: RsaSignatureAlg = RsaSignatureAlg {
    kind: HashKind::Sha512,
    pss: false,
    signature_alg_id: AlgorithmIdentifier::from_slice(RSA_PKCS1_SHA512_ABSENT),
};
static RSA_PSS_SHA256_ALG: RsaSignatureAlg = RsaSignatureAlg {
    kind: HashKind::Sha256,
    pss: true,
    signature_alg_id: alg_id::RSA_PSS_SHA256,
};
static RSA_PSS_SHA384_ALG: RsaSignatureAlg = RsaSignatureAlg {
    kind: HashKind::Sha384,
    pss: true,
    signature_alg_id: alg_id::RSA_PSS_SHA384,
};
static RSA_PSS_SHA512_ALG: RsaSignatureAlg = RsaSignatureAlg {
    kind: HashKind::Sha512,
    pss: true,
    signature_alg_id: alg_id::RSA_PSS_SHA512,
};
static SIG_ALGS: &[&dyn SignatureVerificationAlgorithm] = &[
    &RSA_PKCS1_SHA256_ALG,
    &RSA_PKCS1_SHA384_ALG,
    &RSA_PKCS1_SHA512_ALG,
    &RSA_PKCS1_SHA256_ABSENT_ALG,
    &RSA_PKCS1_SHA384_ABSENT_ALG,
    &RSA_PKCS1_SHA512_ABSENT_ALG,
    &RSA_PSS_SHA256_ALG,
    &RSA_PSS_SHA384_ALG,
    &RSA_PSS_SHA512_ALG,
    &ED25519_ALG,
    &ECDSA_P256_SHA256_ALG,
    &ECDSA_P384_SHA384_ALG,
    &ECDSA_P521_SHA512_ALG,
];
static SIG_MAPPING: &[(SignatureScheme, &[&dyn SignatureVerificationAlgorithm])] = &[
    (SignatureScheme::ED25519, &[&ED25519_ALG]),
    (
        SignatureScheme::ECDSA_NISTP521_SHA512,
        &[&ECDSA_P521_SHA512_ALG],
    ),
    (
        SignatureScheme::ECDSA_NISTP384_SHA384,
        &[&ECDSA_P384_SHA384_ALG],
    ),
    (
        SignatureScheme::ECDSA_NISTP256_SHA256,
        &[&ECDSA_P256_SHA256_ALG],
    ),
    (SignatureScheme::RSA_PSS_SHA512, &[&RSA_PSS_SHA512_ALG]),
    (SignatureScheme::RSA_PSS_SHA384, &[&RSA_PSS_SHA384_ALG]),
    (SignatureScheme::RSA_PSS_SHA256, &[&RSA_PSS_SHA256_ALG]),
    (SignatureScheme::RSA_PKCS1_SHA512, &[&RSA_PKCS1_SHA512_ALG]),
    (SignatureScheme::RSA_PKCS1_SHA384, &[&RSA_PKCS1_SHA384_ALG]),
    (SignatureScheme::RSA_PKCS1_SHA256, &[&RSA_PKCS1_SHA256_ALG]),
];

pub fn crypto_provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: vec![
            SupportedCipherSuite::Tls13(&TLS13_CHACHA),
            SupportedCipherSuite::Tls12(&TLS12_ECDHE_RSA_CHACHA),
            SupportedCipherSuite::Tls12(&TLS12_ECDHE_ECDSA_CHACHA),
        ],
        kx_groups: vec![&X25519],
        signature_verification_algorithms: WebPkiSupportedAlgorithms {
            all: SIG_ALGS,
            mapping: SIG_MAPPING,
        },
        secure_random: &SYSTEM_RANDOM,
        key_provider: &NO_PRIVATE_KEYS,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReseedProxyKind {
    Http,
    Socks5,
}

#[derive(Clone)]
struct ReseedProxy {
    kind: ReseedProxyKind,
    host: String,
    port: u16,
    user: String,
    pass: String,
}

fn parse_reseed_proxy(input: &str) -> Result<ReseedProxy, ReseedError> {
    if input.is_empty()
        || input.len() > 2048
        || input.bytes().any(|b| b.is_ascii_control() || b == b' ')
    {
        return Err(ReseedError::Url);
    }
    let mut url = ghosts_core::http::Url::default();
    if !url.parse(input)
        || url.host.is_empty()
        || url.host.len() > 253
        || (!url.path.is_empty() && url.path != "/")
        || url.has_query
        || !url.frag.is_empty()
        || url.user.len() > 255
        || url.pass.len() > 255
    {
        return Err(ReseedError::Url);
    }
    let kind = match url.schema.as_str() {
        "http" => ReseedProxyKind::Http,
        "socks" | "socks5" => ReseedProxyKind::Socks5,
        _ => return Err(ReseedError::Url),
    };
    if kind == ReseedProxyKind::Socks5 && (!url.user.is_empty() || !url.pass.is_empty()) {
        return Err(ReseedError::Url);
    }
    let port = if url.port != 0 {
        url.port
    } else if kind == ReseedProxyKind::Http {
        80
    } else {
        1080
    };
    Ok(ReseedProxy {
        kind,
        host: url.host,
        port,
        user: url.user,
        pass: url.pass,
    })
}

fn standard_base64(input: &[u8]) -> Result<String, ReseedError> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if input.len() > 512 {
        return Err(ReseedError::Url);
    }
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        out.push(ALPHABET[usize::from(b[0] >> 2)] as char);
        out.push(ALPHABET[usize::from(((b[0] & 0x03) << 4) | (b[1] >> 4))] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[usize::from(((b[1] & 0x0f) << 2) | (b[2] >> 6))] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[usize::from(b[2] & 0x3f)] as char);
        } else {
            out.push('=');
        }
    }
    Ok(out)
}

struct PrefixedStream {
    prefix: Vec<u8>,
    offset: usize,
    inner: TcpStream,
}
impl PrefixedStream {
    fn new(inner: TcpStream, prefix: Vec<u8>) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }
}
impl Read for PrefixedStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.offset < self.prefix.len() {
            let n = buf.len().min(self.prefix.len() - self.offset);
            buf[..n].copy_from_slice(&self.prefix[self.offset..self.offset + n]);
            self.offset += n;
            return Ok(n);
        }
        self.inner.read(buf)
    }
}
impl Write for PrefixedStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.inner.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

impl ReseedProxy {
    fn open_tunnel(&self, host: &str, port: u16) -> Result<PrefixedStream, ReseedError> {
        let mut stream = TcpStream::connect((self.host.as_str(), self.port))
            .map_err(|_| ReseedError::Transport)?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(20)));
        let leftover = match self.kind {
            ReseedProxyKind::Http => self.http_connect(&mut stream, host, port)?,
            ReseedProxyKind::Socks5 => {
                self.socks5_connect(&mut stream, host, port)?;
                Vec::new()
            }
        };
        Ok(PrefixedStream::new(stream, leftover))
    }

    fn http_connect(
        &self,
        stream: &mut TcpStream,
        host: &str,
        port: u16,
    ) -> Result<Vec<u8>, ReseedError> {
        let target = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        let mut request =
            format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Connection: close\r\n");
        if !self.user.is_empty() {
            let credentials = format!("{}:{}", self.user, self.pass);
            let encoded = standard_base64(credentials.as_bytes())?;
            request.push_str(&format!("Proxy-Authorization: Basic {encoded}\r\n"));
        }
        request.push_str("\r\n");
        stream
            .write_all(request.as_bytes())
            .map_err(|_| ReseedError::Transport)?;
        stream.flush().map_err(|_| ReseedError::Transport)?;
        let mut response = Vec::new();
        let mut buffer = [0u8; 1024];
        loop {
            let n = stream
                .read(&mut buffer)
                .map_err(|_| ReseedError::Transport)?;
            if n == 0 {
                return Err(ReseedError::Transport);
            }
            response.extend_from_slice(&buffer[..n]);
            if response.len() > 16 * 1024 {
                return Err(ReseedError::Transport);
            }
            if let Some(end) = response.windows(4).position(|window| window == b"\r\n\r\n") {
                let header_end = end + 4;
                let head = std::str::from_utf8(&response[..header_end])
                    .map_err(|_| ReseedError::Transport)?;
                let status = head
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .and_then(|code| code.parse::<u16>().ok())
                    .ok_or(ReseedError::Transport)?;
                if !(200..300).contains(&status) {
                    return Err(ReseedError::Transport);
                }
                return Ok(response[header_end..].to_vec());
            }
        }
    }

    fn socks5_connect(
        &self,
        stream: &mut TcpStream,
        host: &str,
        port: u16,
    ) -> Result<(), ReseedError> {
        stream
            .write_all(&[5, 1, 0])
            .map_err(|_| ReseedError::Transport)?;
        let mut greeting = [0u8; 2];
        stream
            .read_exact(&mut greeting)
            .map_err(|_| ReseedError::Transport)?;
        if greeting != [5, 0] {
            return Err(ReseedError::Transport);
        }
        let mut request = vec![5, 1, 0];
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            match ip {
                std::net::IpAddr::V4(v4) => {
                    request.push(1);
                    request.extend_from_slice(&v4.octets());
                }
                std::net::IpAddr::V6(v6) => {
                    request.push(4);
                    request.extend_from_slice(&v6.octets());
                }
            }
        } else {
            if host.is_empty() || host.len() > 255 {
                return Err(ReseedError::Url);
            }
            request.push(3);
            request.push(host.len() as u8);
            request.extend_from_slice(host.as_bytes());
        }
        request.extend_from_slice(&port.to_be_bytes());
        stream
            .write_all(&request)
            .map_err(|_| ReseedError::Transport)?;
        let mut head = [0u8; 4];
        stream
            .read_exact(&mut head)
            .map_err(|_| ReseedError::Transport)?;
        if head[0] != 5 || head[1] != 0 || head[2] != 0 {
            return Err(ReseedError::Transport);
        }
        let address_len = match head[3] {
            1 => 4,
            4 => 16,
            3 => {
                let mut len = [0u8; 1];
                stream
                    .read_exact(&mut len)
                    .map_err(|_| ReseedError::Transport)?;
                usize::from(len[0])
            }
            _ => return Err(ReseedError::Transport),
        };
        let mut discard = vec![0u8; address_len + 2];
        stream
            .read_exact(&mut discard)
            .map_err(|_| ReseedError::Transport)?;
        Ok(())
    }
}

/// Verified pure-Rust HTTPS transport for SU3 reseed downloads.
pub struct TlsReseedTransport {
    config: Arc<ClientConfig>,
    proxy: Option<ReseedProxy>,
}
impl TlsReseedTransport {
    pub fn new() -> Result<Self, ReseedError> {
        let roots = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        Self::with_roots(roots)
    }
    pub fn with_roots(roots: RootCertStore) -> Result<Self, ReseedError> {
        Self::with_roots_and_proxy(roots, None)
    }
    pub fn with_roots_and_proxy(
        roots: RootCertStore,
        proxy: Option<&str>,
    ) -> Result<Self, ReseedError> {
        let provider = Arc::new(crypto_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|_| ReseedError::Tls)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let proxy = proxy
            .filter(|value| !value.is_empty())
            .map(parse_reseed_proxy)
            .transpose()?;
        Ok(Self {
            config: Arc::new(config),
            proxy,
        })
    }
    fn request(&self, host: &str, port: u16, path: &str) -> Result<HttpResponse, ReseedError> {
        if host.is_empty()
            || host.len() > 253
            || path.is_empty()
            || path.len() > 1024
            || path.bytes().any(|b| b.is_ascii_control() || b == b' ')
            || host.bytes().any(|b| b.is_ascii_control() || b == b' ')
        {
            return Err(ReseedError::Url);
        }
        let tcp = match &self.proxy {
            Some(proxy) => proxy.open_tunnel(host, port)?,
            None => PrefixedStream::new(
                TcpStream::connect((host, port)).map_err(|_| ReseedError::Transport)?,
                Vec::new(),
            ),
        };
        let _ = tcp.inner.set_read_timeout(Some(Duration::from_secs(20)));
        let _ = tcp.inner.set_write_timeout(Some(Duration::from_secs(20)));
        let server_name: ServerName<'static> = ServerName::try_from(host.to_owned())
            .map_err(|_| ReseedError::Url)?
            .to_owned();
        let connection = ClientConnection::new(self.config.clone(), server_name)
            .map_err(|_| ReseedError::Tls)?;
        let mut tls = StreamOwned::new(connection, tcp);
        let host_header = if port == 443 {
            host.to_owned()
        } else {
            format!("{host}:{port}")
        };
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: ghosts\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
        );
        tls.write_all(request.as_bytes())
            .map_err(|_| ReseedError::Transport)?;
        tls.flush().map_err(|_| ReseedError::Transport)?;
        let mut bytes = Vec::new();
        let limit = MAX_RESEED_CONTENT.saturating_add(MAX_HEADER);
        let mut buffer = [0u8; 16 * 1024];
        loop {
            match tls.read(&mut buffer) {
                Ok(0) => break,
                Ok(n) => {
                    if bytes.len() + n > limit {
                        return Err(ReseedError::Oversized);
                    }
                    bytes.extend_from_slice(&buffer[..n]);
                    // Stop early if a complete length-framed response is present.
                    if length_framed_response_complete(&bytes) {
                        break;
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return Err(ReseedError::Transport),
            }
        }
        let limits = http_limits();
        let Some((response, header_len)) =
            HttpResponseParser::parse(&bytes, &limits).map_err(|_| ReseedError::Transport)?
        else {
            return Err(ReseedError::Transport);
        };
        let raw_body = &bytes[header_len..];
        let mut body = match response.framing().map_err(|_| ReseedError::Transport)? {
            BodyFraming::None => raw_body.to_vec(),
            BodyFraming::Length(length) => {
                let length = usize::try_from(length).map_err(|_| ReseedError::Oversized)?;
                if length > MAX_RESEED_CONTENT || raw_body.len() < length {
                    return Err(ReseedError::Transport);
                }
                raw_body[..length].to_vec()
            }
            BodyFraming::Chunked => {
                merge_chunked(raw_body, &limits).map_err(|_| ReseedError::Transport)?
            }
        };
        if response.is_gzipped(false) {
            body = gunzip(&body, MAX_RESEED_CONTENT).map_err(|_| ReseedError::Transport)?;
        }
        let headers = response
            .headers
            .iter()
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
            .collect();
        Ok(HttpResponse {
            status: response.code,
            headers,
            body,
        })
    }
}
impl ReseedTransport for TlsReseedTransport {
    fn get(&mut self, host: &str, port: u16, path: &str) -> Result<HttpResponse, ReseedError> {
        self.request(host, port, path)
    }
}

/// Open one outbound TCP tunnel through a validated HTTP CONNECT or
/// unauthenticated SOCKS5 proxy. Intended for transport proxying.
pub(crate) fn open_proxy_tcp(
    proxy_url: &str,
    host: &str,
    port: u16,
) -> Result<TcpStream, ReseedError> {
    if host.is_empty()
        || host.len() > 253
        || host.bytes().any(|b| b.is_ascii_control() || b == b' ')
        || port == 0
    {
        return Err(ReseedError::Url);
    }
    let proxy = parse_reseed_proxy(proxy_url)?;
    let mut stream = TcpStream::connect((proxy.host.as_str(), proxy.port))
        .map_err(|_| ReseedError::Transport)?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(20)));
    match proxy.kind {
        ReseedProxyKind::Http => {
            let leftover = proxy.http_connect(&mut stream, host, port)?;
            if !leftover.is_empty() {
                return Err(ReseedError::Transport);
            }
        }
        ReseedProxyKind::Socks5 => proxy.socks5_connect(&mut stream, host, port)?,
    }
    Ok(stream)
}

/// Fetch a SU3 reseed archive over verified pure-Rust TLS, optionally through
/// an HTTP CONNECT or unauthenticated SOCKS5 proxy.
pub fn fetch_https_su3_verified(
    url: &str,
    policy: &FetchPolicy,
    proxy: Option<&str>,
) -> Result<Vec<u8>, ReseedError> {
    let roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let mut transport = TlsReseedTransport::with_roots_and_proxy(roots, proxy)?;
    fetch_https_su3(url, policy, &mut transport)
}

// --- Pure-Rust TLS server support for local I2PControl ---------------------
const RSA_OID: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const ED25519_OID: &[u8] = &[0x2b, 0x65, 0x70];

fn der_positive_integer(bytes: &[u8]) -> Option<BigUint> {
    if bytes.is_empty() || bytes[0] & 0x80 != 0 || bytes.len() > 1026 {
        return None;
    }
    let value = if bytes[0] == 0 { &bytes[1..] } else { bytes };
    if value.is_empty() {
        return None;
    }
    Some(BigUint::from_bytes_be(value))
}

#[derive(Clone)]
struct RsaPrivateKey {
    n: BigUint,
    d: BigUint,
    size: usize,
}
fn parse_rsa_private_key_der(der: &[u8]) -> Option<RsaPrivateKey> {
    let (tag, seq, rest) = der_tlv(der)?;
    if tag != 0x30 || !rest.is_empty() {
        return None;
    }
    let (tag, _version, rest) = der_tlv(seq)?;
    if tag != 0x02 {
        return None;
    }
    let (tag, modulus, rest) = der_tlv(rest)?;
    if tag != 0x02 {
        return None;
    }
    let (tag, _public_exp, rest) = der_tlv(rest)?;
    if tag != 0x02 {
        return None;
    }
    let (tag, private_exp, _rest) = der_tlv(rest)?;
    if tag != 0x02 {
        return None;
    }
    let n = der_positive_integer(modulus)?;
    let d = der_positive_integer(private_exp)?;
    let bits = n.bits();
    if !(2048..=8192).contains(&bits) || d < BigUint::from(2u8) || d >= n {
        return None;
    }
    Some(RsaPrivateKey {
        size: n.to_bytes_be().len(),
        n,
        d,
    })
}
#[derive(Clone)]
enum ServerKeyKind {
    Ed25519([u8; 32]),
    Rsa(RsaPrivateKey),
}
#[derive(Debug)]
struct ServerSigningKey {
    kind: ServerKeyKind,
}
impl std::fmt::Debug for RsaPrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RsaPrivateKey(..)")
    }
}
impl std::fmt::Debug for ServerKeyKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ed25519(_) => f.write_str("Ed25519(..)"),
            Self::Rsa(key) => f.debug_tuple("Rsa").field(key).finish(),
        }
    }
}
impl ServerSigningKey {
    fn from_pkcs8(der: &[u8]) -> Option<Self> {
        let (tag, seq, rest) = der_tlv(der)?;
        if tag != 0x30 || !rest.is_empty() {
            return None;
        }
        let (tag, _version, rest) = der_tlv(seq)?;
        if tag != 0x02 {
            return None;
        }
        let (tag, alg, rest) = der_tlv(rest)?;
        if tag != 0x30 {
            return None;
        }
        let (tag, oid, _params) = der_tlv(alg)?;
        if tag != 0x06 {
            return None;
        }
        let (tag, private_key, rest) = der_tlv(rest)?;
        if tag != 0x04 || !rest.is_empty() {
            return None;
        }
        if oid == RSA_OID {
            return parse_rsa_private_key_der(private_key).map(|key| Self {
                kind: ServerKeyKind::Rsa(key),
            });
        }
        if oid == ED25519_OID {
            let seed: [u8; 32] = if private_key.len() == 32 {
                private_key.try_into().ok()?
            } else {
                let (tag, inner, rest) = der_tlv(private_key)?;
                if tag != 0x04 || !rest.is_empty() || inner.len() != 32 {
                    return None;
                }
                inner.try_into().ok()?
            };
            return Some(Self {
                kind: ServerKeyKind::Ed25519(seed),
            });
        }
        None
    }
    fn scheme_for(&self, offered: &[SignatureScheme]) -> Option<SignatureScheme> {
        match &self.kind {
            ServerKeyKind::Ed25519(_) => offered
                .iter()
                .copied()
                .find(|scheme| *scheme == SignatureScheme::ED25519),
            ServerKeyKind::Rsa(_) => offered.iter().copied().find(|scheme| {
                matches!(
                    scheme,
                    SignatureScheme::RSA_PSS_SHA512
                        | SignatureScheme::RSA_PSS_SHA384
                        | SignatureScheme::RSA_PSS_SHA256
                )
            }),
        }
    }
}
impl SigningKey for ServerSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        let scheme = self.scheme_for(offered)?;
        Some(Box::new(ServerSigner {
            key: self.kind.clone(),
            scheme,
        }))
    }
    fn algorithm(&self) -> SignatureAlgorithm {
        match self.kind {
            ServerKeyKind::Ed25519(_) => SignatureAlgorithm::ED25519,
            ServerKeyKind::Rsa(_) => SignatureAlgorithm::RSA,
        }
    }
}
struct ServerSigner {
    key: ServerKeyKind,
    scheme: SignatureScheme,
}
impl std::fmt::Debug for ServerSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ServerSigner(..)")
    }
}
impl Signer for ServerSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, RustlsError> {
        match (&self.key, self.scheme) {
            (ServerKeyKind::Ed25519(seed), SignatureScheme::ED25519) => {
                let keys = ghosts_crypto::modern::ed25519::Ed25519Private::from_seed(seed);
                Ok(keys.sign(message).to_vec())
            }
            (
                ServerKeyKind::Rsa(key),
                SignatureScheme::RSA_PSS_SHA512
                | SignatureScheme::RSA_PSS_SHA384
                | SignatureScheme::RSA_PSS_SHA256,
            ) => {
                let kind = match self.scheme {
                    SignatureScheme::RSA_PSS_SHA512 => HashKind::Sha512,
                    SignatureScheme::RSA_PSS_SHA384 => HashKind::Sha384,
                    _ => HashKind::Sha256,
                };
                rsa_pss_sign(key, kind, message)
            }
            _ => Err(RustlsError::General("unsupported server signature".into())),
        }
    }
    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}
fn rsa_pss_sign(
    key: &RsaPrivateKey,
    kind: HashKind,
    message: &[u8],
) -> Result<Vec<u8>, RustlsError> {
    let mod_bits = key.n.bits() as usize;
    let em_bits = mod_bits.saturating_sub(1);
    let em_len = em_bits.div_ceil(8);
    let hlen = kind.len();
    let db_len = em_len
        .checked_sub(hlen + 1)
        .ok_or(RustlsError::EncryptError)?;
    let ps_len = db_len
        .checked_sub(hlen + 1)
        .ok_or(RustlsError::EncryptError)?;
    let mut salt = vec![0u8; hlen];
    getrandom::getrandom(&mut salt).map_err(|_| RustlsError::EncryptError)?;
    let mut m_prime = vec![0u8; 8];
    m_prime.extend_from_slice(&kind.digest(message));
    m_prime.extend_from_slice(&salt);
    let h = kind.digest(&m_prime);
    let mut db = vec![0u8; db_len];
    db[ps_len] = 1;
    db[ps_len + 1..].copy_from_slice(&salt);
    let mask = mgf1(kind, &h, db_len);
    for (slot, mask) in db.iter_mut().zip(mask) {
        *slot ^= mask;
    }
    let top_bits = em_len * 8 - em_bits;
    if top_bits > 0 {
        db[0] &= 0xffu8 >> top_bits;
    }
    let mut em = Vec::with_capacity(em_len);
    em.extend_from_slice(&db);
    em.extend_from_slice(&h);
    em.push(0xbc);
    let value = BigUint::from_bytes_be(&em);
    let signature = value.modpow(&key.d, &key.n).to_bytes_be();
    if signature.len() > key.size {
        return Err(RustlsError::EncryptError);
    }
    let mut out = vec![0u8; key.size];
    out[key.size - signature.len()..].copy_from_slice(&signature);
    Ok(out)
}

/// Build a TLS 1.3/1.2 server config from PEM certificate chain and private key
/// (PKCS#8 Ed25519 or PKCS#8/PKCS#1 RSA). Used for local I2PControl HTTPS.
pub fn server_config_from_pem(
    cert_pem: &str,
    key_pem: &str,
) -> Result<Arc<ServerConfig>, ReseedError> {
    let certs: Vec<CertificateDer<'static>> = pem_der_blocks(cert_pem, "CERTIFICATE")?
        .into_iter()
        .map(CertificateDer::from)
        .collect();
    if certs.is_empty() || certs.len() > 8 {
        return Err(ReseedError::Pem);
    }
    let key_der = if let Ok(mut blocks) = pem_der_blocks(key_pem, "PRIVATE KEY") {
        blocks.drain(..).next().ok_or(ReseedError::Pem)?
    } else {
        pem_der_blocks(key_pem, "RSA PRIVATE KEY")?
            .into_iter()
            .next()
            .ok_or(ReseedError::Pem)?
    };
    let key = if let Ok(blocks) = pem_der_blocks(key_pem, "RSA PRIVATE KEY") {
        parse_rsa_private_key_der(&blocks[0])
            .map(|key| ServerSigningKey {
                kind: ServerKeyKind::Rsa(key),
            })
            .ok_or(ReseedError::Pem)?
    } else {
        ServerSigningKey::from_pkcs8(&key_der).ok_or(ReseedError::Pem)?
    };
    let provider = Arc::new(crypto_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|_| ReseedError::Tls)?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(CertifiedKey::new(
            certs,
            Arc::new(key),
        ))));
    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex<const N: usize>(input: &str) -> [u8; N] {
        assert_eq!(input.len(), N * 2);
        std::array::from_fn(|i| u8::from_str_radix(&input[2 * i..2 * i + 2], 16).expect("hex"))
    }

    #[test]
    fn ed25519_provider_verifies_rfc8032_vector() {
        let public_key =
            hex::<32>("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        let signature = hex::<64>(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        );
        assert!(
            ED25519_ALG
                .verify_signature(&public_key, b"", &signature)
                .is_ok()
        );
        assert!(
            ED25519_ALG
                .verify_signature(&public_key, b"x", &signature)
                .is_err()
        );
        let mut bad = signature;
        bad[0] ^= 1;
        assert!(
            ED25519_ALG
                .verify_signature(&public_key, b"", &bad)
                .is_err()
        );
    }

    const RSA_PUBLIC_KEY: &str = "3082010a0282010100a4cfa35c7fa6cd6408625c447e2053de107973b6bb93df06c77a642cb827bc1904da885bec12c6e405a13c04c12f4ec9f0e49397888117f77c834fc28c1f624d69a78856d20dfb6290f0d128d38860503b741a1e543c26efa4ac5affe46773acdc46139986cbac02fe9e9d2c8fd5021070fa7755e724f53cf43724364ddfcec486893a7151e2c1a50399c534a316776d6874b64f59bfd6284567f66b86fbe0fd028493a1b8f54fe42769122384a438a9e218e9c7ec219f75cfedb191c5ffed052c1f47c8f9ae6b3362f13d6d013a70d8adcf01c4fac0200a16e31733fa8e3cd23f05a079e5c8e2461bae6412e84527a9ed7a77edf0b591ec770f0ad7de22c8c50203010001";
    const RSA_MESSAGE: &[u8] = b"ghosts tls provider known answer";

    #[test]
    fn rsa_provider_verifies_pkcs1_and_pss_vectors() {
        let public_key = hex::<270>(RSA_PUBLIC_KEY);
        let cases: &[(&RsaSignatureAlg, &str)] = &[
            (
                &RSA_PKCS1_SHA256_ALG,
                "149e22d56a82c0f572970e42b67a88a08deccb6967bbb888e11108f012d9c396b92d2651625344f6f30232f040fa398d074e84c4b4a5ebeb7ea959a9fd147f2be200b77dc73388724d10bc0eb819d0d9be5699e227707e5bf7a5ddc9338a34d0d73257af14c4501566c6c8cbe6fed784c5c32626d8c947e64bd75e1eb42739bec7859de0dab6a150eee1acd43339b7cde74f01bf31c55da4bd702b6ffa71ff84bbf1ff410f6e72d8b29c862766a5a347983dcfa8e0d9d6161a76cbf554a65995953819f51d7d2c0541dd74ab189a9bf748a251c12218c5c92d3b155684fb10477937fe0cc50394fae3977abb80311c49120c0106f70ad404ce2629e30329fbdc",
            ),
            (
                &RSA_PKCS1_SHA384_ALG,
                "62686cc5a3bc3971b10a6deb014e73f7d50d14959dc858761072e53443c7244d4df737a5f4f8fc04bdb4c9988dd79a5771241d0f303ab0d2d8d087594f9dc22ab0df0a83b0a11cb8e653fda952af825b435d82e1269c1c001ff55ec09fa7a6c3d2148dbc3a4cd525787a8208d8eac188ba89ed32af79f3bf3073b0bc20a51d64ac802d92f0a600c30d65572d2468b050e341574a3cddfbb76d9cd7a39dd3675739537b4311c64de377c9ebc85b2bb8428dd11d3b2281a0ad65b7a54db732eeda6d716896af390260c3adbcf8c178b09da98bebb31f6590adfb0e0642f293ff9744e1ed70b9aa7dd9b2fe564fbf0654461bca94714514b3261b649a8a043abc60",
            ),
            (
                &RSA_PKCS1_SHA512_ALG,
                "77bd43f1ca49f09b2b0154b16a32629294ddc9652713a79376a9531614ead8a4b192e42ea56be9c11e019aa4692e9c948e008a9b8e184af8d2cb827f7345d2ecb1ba43d3b089cd75e17fa827afc173398b1e6d48e46e08d3b5bc29884bab49e4f5054fb726582a2b5df61c8ac3a9a841858799368074eeeb5112300877ccb348265ad5616a1749acf5096e702079120ed7cc169126d09b4bc638822d8c5b7e8382d6cd319b32c78ec7cd4a4d52b872c82337991eef0193c83f9834b0105b8ede74723029e7bcd5ace1aac7fce28ebca303f540a2646ddc6bb9c1cfc8d505efa99d2bc02e794cee7eb23281d32e6769a13964045c4f6e1b5ee59b1ac040c883f9",
            ),
            (
                &RSA_PSS_SHA256_ALG,
                "9560104ee00825115c27c4ea505dd8cb7b1b3300cbfd58504aefd53b3c64ba4800ba57c9fcef77e6a0316feea71880f83f3657f5a539703d3200bcc3561629279b832f7e541dc94835d4825e5c7c0df497c7d0e14a5dc46b5c34f87b8e0042c106942249e512057309c0249376289e130b5c3a0299fc4fbc9a35039c248e084a9cf665837845fb37faddf00b3be51fb67a9a05974efcc00c6d65efd3c18a0dcfd42a0d89b0cb44a45c0f7dabdf5630bded7cfbf8194ed2f6fdaf00c5ca6629a7b5cf5dff0c22763b07f09daaee1be7fd00958507b5b3ec5293f13364596eba95dbc410f37bd34fb8588f09da6a7fdecffd8ff7fc0b8cf19ad7f248401d9f069f",
            ),
            (
                &RSA_PSS_SHA256_ALG,
                "73bdfe3647cbc39908b44f04d7e3d14000ec02a3e6c563491cf4f02c800fad5b2ba7434fdb6797be0b438e54420204c9231b8ef501ce2798e4ab0f45804ec286ad75b83fca8f853c2dfc9a15760f69c69e772930da531aafdacc6c92ae95f6bc76072a6583d8e52a78b8827a71cf0b587f5c8e5c446533c620d270157f4ed300b70eb2a6d97c060a66c3aaa59081ac50f0564e1b8cbf0249303fc99e411cc0ccd2dc7f89f99daba8a287143b0ff6dbe385f00f87a246eecbbdf27276db5210bb23deb11f1bab913e27c4742abeea5860e67b396bf26b69dea105232a193d2f9c6dea89b84ad29f1fadb016f7ea2350d974f2e4c84671e3bd9b929c5d52e22fc1",
            ),
        ];
        for (alg, signature_hex) in cases {
            let signature = hex::<256>(signature_hex);
            assert!(
                alg.verify_signature(&public_key, RSA_MESSAGE, &signature)
                    .is_ok()
            );
            assert!(
                alg.verify_signature(&public_key, b"wrong message", &signature)
                    .is_err()
            );
            let mut bad = signature;
            bad[0] ^= 1;
            assert!(
                alg.verify_signature(&public_key, RSA_MESSAGE, &bad)
                    .is_err()
            );
        }
    }

    #[test]
    fn provider_metadata_is_minimal_rust_only() {
        let provider = crypto_provider();
        assert_eq!(provider.cipher_suites.len(), 3);
        assert_eq!(
            provider.cipher_suites[0].suite(),
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
        );
        assert_eq!(
            provider.cipher_suites[1].suite(),
            CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
        );
        assert_eq!(
            provider.cipher_suites[2].suite(),
            CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
        );
        assert_eq!(provider.kx_groups.len(), 1);
        assert_eq!(provider.kx_groups[0].name(), NamedGroup::X25519);
        assert_eq!(
            provider
                .signature_verification_algorithms
                .supported_schemes(),
            vec![
                SignatureScheme::ED25519,
                SignatureScheme::ECDSA_NISTP521_SHA512,
                SignatureScheme::ECDSA_NISTP384_SHA384,
                SignatureScheme::ECDSA_NISTP256_SHA256,
                SignatureScheme::RSA_PSS_SHA512,
                SignatureScheme::RSA_PSS_SHA384,
                SignatureScheme::RSA_PSS_SHA256,
                SignatureScheme::RSA_PKCS1_SHA512,
                SignatureScheme::RSA_PKCS1_SHA384,
                SignatureScheme::RSA_PKCS1_SHA256,
            ]
        );
    }
}
