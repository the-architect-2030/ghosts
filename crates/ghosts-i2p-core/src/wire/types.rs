use super::WireError;
use std::fmt;

/// Fixed-size **public** wire bytes, replacing the byte-storage part of C++ Tag.
/// Comparisons/hashing are not constant-time; do not use this as a secret key type.
/// Debug formatting deliberately omits bytes. Encoding and randomness belong to
/// later modules, not to this storage type.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FixedBytes<const N: usize>([u8; N]);

impl<const N: usize> FixedBytes<N> {
    /// Exact byte length.
    pub const LEN: usize = N;

    /// Constructs a value from an exactly sized array.
    pub const fn from_bytes(bytes: [u8; N]) -> Self {
        Self(bytes)
    }

    /// Constructs a value filled with one byte.
    pub const fn filled(byte: u8) -> Self {
        Self([byte; N])
    }

    /// Borrows the stored bytes.
    pub fn as_bytes(&self) -> &[u8; N] {
        &self.0
    }

    /// Returns the stored array.
    pub fn into_bytes(self) -> [u8; N] {
        self.0
    }

    /// Tests whether every byte is zero. Not constant-time.
    pub fn is_zero(&self) -> bool {
        self.0.iter().all(|byte| *byte == 0)
    }

    /// Reads a bit in most-significant-bit-first order, or `None` out of range.
    pub fn bit(&self, index: usize) -> Option<bool> {
        self.0
            .get(index / 8)
            .map(|byte| byte & (0x80 >> (index % 8)) != 0)
    }
}

impl<const N: usize> TryFrom<&[u8]> for FixedBytes<N> {
    type Error = WireError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        let array = bytes.try_into().map_err(|_| WireError::InvalidLength {
            expected: N,
            actual: bytes.len(),
        })?;
        Ok(Self(array))
    }
}

impl<const N: usize> From<[u8; N]> for FixedBytes<N> {
    fn from(bytes: [u8; N]) -> Self {
        Self(bytes)
    }
}

impl<const N: usize> AsRef<[u8]> for FixedBytes<N> {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl<const N: usize> fmt::Debug for FixedBytes<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FixedBytes")
            .field("length", &N)
            .finish_non_exhaustive()
    }
}

/// A generic 32-byte public hash, without a router/destination domain.
pub type Hash32 = FixedBytes<32>;

macro_rules! hash_type {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(FixedBytes<32>);

        impl $name {
            /// Exact byte length.
            pub const LEN: usize = 32;

            /// Constructs a domain-specific public hash.
            pub const fn from_bytes(bytes: [u8; 32]) -> Self {
                Self(FixedBytes::from_bytes(bytes))
            }

            /// Borrows the hash bytes.
            pub fn as_bytes(&self) -> &[u8; 32] {
                self.0.as_bytes()
            }

            /// Returns the hash bytes.
            pub fn into_bytes(self) -> [u8; 32] {
                self.0.into_bytes()
            }
        }

        impl TryFrom<&[u8]> for $name {
            type Error = WireError;

            fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
                FixedBytes::try_from(bytes).map(Self)
            }
        }

        impl AsRef<[u8]> for $name {
            fn as_ref(&self) -> &[u8] {
                self.0.as_ref()
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name))
                    .field("length", &32)
                    .finish_non_exhaustive()
            }
        }
    };
}

hash_type!(
    RouterHash,
    "A router identity hash, distinct from a destination hash.
````compile_fail
use ghosts_i2p_core::wire::{RouterHash, DestinationHash};
let router: RouterHash = DestinationHash::from_bytes([0; 32]);
````"
);
hash_type!(
    DestinationHash,
    "A destination identity hash, distinct from a router hash."
);

macro_rules! id_type {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(u32);

        impl $name {
            /// Wraps a public wire identifier. Protocol-specific zero/reserved
            /// value policies are enforced by the consuming protocol module.
            pub const fn new(value: u32) -> Self {
                Self(value)
            }

            /// Returns the wire integer; serialize with explicit endianness.
            pub const fn value(self) -> u32 {
                self.0
            }
        }
    };
}

id_type!(
    TunnelId,
    "A 32-bit tunnel identifier, distinct from an I2NP message ID."
);
id_type!(
    MessageId,
    "A 32-bit I2NP message identifier, distinct from a tunnel ID.
````compile_fail
use ghosts_i2p_core::wire::{TunnelId, MessageId};
let tunnel: TunnelId = MessageId::new(1);
````"
);
