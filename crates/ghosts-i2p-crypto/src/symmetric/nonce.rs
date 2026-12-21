//! Bounded AEAD nonce construction.
//!
//! I2P's Noise AEAD uses a 12-byte nonce: four zero bytes followed by the 64-bit
//! little-endian counter. [`NonceCounter`] refuses to wrap, so a channel that
//! somehow reached the counter limit terminates instead of reusing a nonce.

/// 96-bit AEAD nonce length in bytes.
pub const AEAD_NONCE_LEN: usize = 12;

/// Builds the 12-byte nonce used by I2P's Noise AEAD.
#[must_use]
pub fn noise_nonce(counter: u64) -> [u8; AEAD_NONCE_LEN] {
    let mut nonce = [0u8; AEAD_NONCE_LEN];
    nonce[4..].copy_from_slice(&counter.to_le_bytes());
    nonce
}

/// A monotonic 64-bit nonce counter that terminates instead of wrapping.
#[derive(Debug, Clone, Copy)]
pub struct NonceCounter {
    next: u64,
}

impl NonceCounter {
    /// Starts at zero.
    #[must_use]
    pub const fn new() -> Self {
        Self { next: 0 }
    }

    /// Starts at `value` (used to resume or to test the exhaustion edge).
    #[must_use]
    pub const fn starting_at(value: u64) -> Self {
        Self { next: value }
    }

    /// Current counter value: the next nonce to be issued.
    #[must_use]
    pub const fn value(&self) -> u64 {
        self.next
    }

    /// Returns the next nonce, or `None` once the counter is exhausted.
    #[must_use]
    pub fn next_nonce(&mut self) -> Option<[u8; AEAD_NONCE_LEN]> {
        let current = self.next;
        self.next = current.checked_add(1)?;
        Some(noise_nonce(current))
    }
}

impl Default for NonceCounter {
    fn default() -> Self {
        Self::new()
    }
}
