//! Modern key agreement, signatures and OS entropy (M10).
//!
//! [`rng`] wraps OS entropy with no fallback, [`x25519`] provides X25519
//! agreement with low-order rejection, and [`ed25519`] provides Ed25519
//! signing/verification. Secret material uses `zeroize`/dalek types and is never
//! debug-printed.

pub mod ed25519;
pub mod reddsa;
pub mod rng;
pub mod x25519;
