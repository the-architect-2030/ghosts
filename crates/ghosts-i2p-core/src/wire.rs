//! Bounded, allocation-free wire primitives with explicit byte order.
//!
//! Reads/writes are atomic per operation: failure preserves cursor position and
//! output bytes. Cursor offsets are relative to its original slice; a subcursor
//! starts a new offset domain at zero. These primitives do not validate I2P
//! message semantics. See `docs/M01.md` for contracts, scope and test evidence.

mod error;
mod types;
mod writer;

pub use error::{TruncatedInput, WireError};
pub use types::{DestinationHash, FixedBytes, Hash32, MessageId, RouterHash, TunnelId};
pub use writer::ByteWriter;

use std::fmt;

/// Sums output component sizes with checked arithmetic and a hard policy limit.
/// Performs no allocation. Standalone errors use offset zero. This can size a
/// multi-field message before supplying a buffer to [`ByteWriter`].
pub fn checked_output_size(lengths: &[usize], limit: usize) -> Result<usize, WireError> {
    let mut total = 0usize;
    for length in lengths {
        total = total
            .checked_add(*length)
            .ok_or(WireError::LengthOverflow { offset: 0 })?;
        if total > limit {
            return Err(WireError::LimitExceeded {
                offset: 0,
                length: total,
                limit,
            });
        }
    }
    Ok(total)
}

/// Available unsigned length-prefix formats. No host-endian format is provided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LengthPrefix {
    /// One byte.
    U8,
    /// Two bytes, big endian.
    U16Be,
    /// Two bytes, little endian.
    U16Le,
    /// Four bytes, big endian.
    U32Be,
    /// Four bytes, little endian.
    U32Le,
}

impl LengthPrefix {
    /// Encoded prefix width in bytes.
    pub const fn width(self) -> usize {
        match self {
            Self::U8 => 1,
            Self::U16Be | Self::U16Le => 2,
            Self::U32Be | Self::U32Le => 4,
        }
    }

    /// Largest payload representable by this prefix and the current `usize`.
    pub fn max_length(self) -> usize {
        match self {
            Self::U8 => u8::MAX.into(),
            Self::U16Be | Self::U16Le => u16::MAX.into(),
            Self::U32Be | Self::U32Le => usize::try_from(u32::MAX).unwrap_or(usize::MAX),
        }
    }

    /// Checks the policy limit, prefix range and prefix-plus-payload arithmetic.
    /// No allocation is performed. Standalone errors use offset zero.
    pub fn checked_size(self, length: usize, limit: usize) -> Result<usize, WireError> {
        self.checked_size_at(0, length, limit)
    }

    fn checked_size_at(
        self,
        offset: usize,
        length: usize,
        limit: usize,
    ) -> Result<usize, WireError> {
        let limit = limit.min(self.max_length());
        if length > limit {
            return Err(WireError::LimitExceeded {
                offset,
                length,
                limit,
            });
        }
        length
            .checked_add(self.width())
            .ok_or(WireError::LengthOverflow { offset })
    }
}

/// An opaque, cheap checkpoint tied to an exact borrowed slice range, not a
/// unique cursor instance. Other cursors over that same range may use it; parent
/// and child ranges cannot exchange checkpoints unless the ranges are identical.
/// Carries an input borrow, so it cannot outlive the source data.
///
/// ```compile_fail
/// use ghosts_i2p_core::wire::{ByteCursor, Checkpoint};
/// let input = [0u8; 4];
/// // Arbitrary checkpoint positions cannot be constructed by a caller.
/// let forged = Checkpoint { input: &input, position: usize::MAX };
/// ByteCursor::new(&input).restore(forged).unwrap();
/// ```
///
/// ```compile_fail
/// use ghosts_i2p_core::wire::ByteCursor;
/// let checkpoint = {
///     let input = vec![0u8; 4];
///     ByteCursor::new(&input).checkpoint()
/// };
/// println!("{checkpoint:?}");
/// ```
#[derive(Clone, Copy)]
pub struct Checkpoint<'a> {
    input: &'a [u8],
    position: usize,
}

impl fmt::Debug for Checkpoint<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Checkpoint")
            .field("position", &self.position)
            .field("length", &self.input.len())
            .finish_non_exhaustive()
    }
}

/// A reader bounded by a borrowed slice, with checked reads and explicit restore.
/// Returned slices borrow the input, not the cursor. Debug output omits data.
/// All failed reads preserve position, including complete length-prefixed fields.
///
/// ```
/// use ghosts_i2p_core::wire::{ByteCursor, TruncatedInput};
/// let mut cursor = ByteCursor::new(&[0x12, 0x34, 0x56]);
/// assert_eq!(cursor.read_u16_be()?, 0x1234);
/// assert_eq!(cursor.read_u8()?, 0x56);
/// assert!(cursor.is_empty());
/// assert_eq!(cursor.read_bytes(1), Err(TruncatedInput {
///     offset: 3, needed: 1, remaining: 0,
/// }));
/// # Ok::<(), TruncatedInput>(())
/// ```
pub struct ByteCursor<'a> {
    input: &'a [u8],
    position: usize,
}

impl<'a> ByteCursor<'a> {
    /// Starts at offset zero, bounded by `input.len()`.
    pub fn new(input: &'a [u8]) -> Self {
        Self { input, position: 0 }
    }

    /// Bytes consumed from this cursor's original slice.
    pub fn position(&self) -> usize {
        self.position
    }

    /// Bytes available to read.
    pub fn remaining(&self) -> usize {
        self.input.len() - self.position
    }

    /// Whether all bytes have been consumed.
    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    /// Captures a position that can later be restored within the same slice range.
    pub fn checkpoint(&self) -> Checkpoint<'a> {
        Checkpoint {
            input: self.input,
            position: self.position,
        }
    }

    /// Restores a checkpoint, either backward or forward. A foreign-range
    /// checkpoint is rejected without changing state. Positions are not public
    /// and cannot be forged using safe Rust.
    pub fn restore(&mut self, checkpoint: Checkpoint<'a>) -> Result<(), WireError> {
        if !std::ptr::eq(self.input, checkpoint.input) {
            return Err(WireError::InvalidCheckpoint {
                offset: self.position,
            });
        }
        self.position = checkpoint.position;
        Ok(())
    }

    /// Reserves exactly `length` bytes from the parent and creates a child reader
    /// bounded to that field, starting at child offset zero. Creation failure
    /// does not advance the parent; later child failures do not rewind it.
    pub fn subcursor(&mut self, length: usize) -> Result<Self, TruncatedInput> {
        self.read_bytes(length).map(Self::new)
    }

    /// Requires complete consumption without changing the cursor on either result.
    pub fn finish(&self) -> Result<(), WireError> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(WireError::TrailingBytes {
                offset: self.position,
                remaining: self.remaining(),
            })
        }
    }

    /// Reads exactly `length` bytes without allocation. Zero-length reads always
    /// succeed. Oversized requests, including `usize::MAX`, fail without advancing
    /// or adding an unvalidated length to the offset.
    pub fn read_bytes(&mut self, length: usize) -> Result<&'a [u8], TruncatedInput> {
        let bytes = self
            .input
            .get(self.position..)
            .and_then(|rest| rest.get(..length))
            .ok_or(TruncatedInput {
                offset: self.position,
                needed: length,
                remaining: self.remaining(),
            })?;
        // The checked slice proves this sum cannot exceed the original length.
        self.position += length;
        Ok(bytes)
    }

    /// Copies an exactly sized array. `N` is a trusted compile-time size, not a
    /// decoded wire length. Failure does not consume bytes.
    pub fn read_array<const N: usize>(&mut self) -> Result<[u8; N], TruncatedInput> {
        let mut array = [0; N];
        array.copy_from_slice(self.read_bytes(N)?);
        Ok(array)
    }

    /// Reads public fixed-size bytes; not a secret-key operation.
    pub fn read_fixed<const N: usize>(&mut self) -> Result<FixedBytes<N>, TruncatedInput> {
        self.read_array().map(FixedBytes::from_bytes)
    }

    /// Reads a single unsigned byte.
    pub fn read_u8(&mut self) -> Result<u8, TruncatedInput> {
        self.read_array().map(|[byte]| byte)
    }

    /// Reads an unsigned 16-bit big-endian integer.
    pub fn read_u16_be(&mut self) -> Result<u16, TruncatedInput> {
        self.read_array().map(u16::from_be_bytes)
    }

    /// Reads an unsigned 16-bit little-endian integer.
    pub fn read_u16_le(&mut self) -> Result<u16, TruncatedInput> {
        self.read_array().map(u16::from_le_bytes)
    }

    /// Reads an unsigned 32-bit big-endian integer.
    pub fn read_u32_be(&mut self) -> Result<u32, TruncatedInput> {
        self.read_array().map(u32::from_be_bytes)
    }

    /// Reads an unsigned 32-bit little-endian integer.
    pub fn read_u32_le(&mut self) -> Result<u32, TruncatedInput> {
        self.read_array().map(u32::from_le_bytes)
    }

    /// Reads an unsigned 64-bit big-endian integer.
    pub fn read_u64_be(&mut self) -> Result<u64, TruncatedInput> {
        self.read_array().map(u64::from_be_bytes)
    }

    /// Reads an unsigned 64-bit little-endian integer.
    pub fn read_u64_le(&mut self) -> Result<u64, TruncatedInput> {
        self.read_array().map(u64::from_le_bytes)
    }

    /// Reads a bounded length-prefixed field. The prefix, policy/representation
    /// limits and payload are all checked before committing the position.
    /// Truncation offsets identify the failing prefix/payload; limit errors
    /// identify the field's starting offset. No length-based allocation.
    pub fn read_length_prefixed(
        &mut self,
        prefix: LengthPrefix,
        limit: usize,
    ) -> Result<&'a [u8], WireError> {
        let mut probe = Self {
            input: self.input,
            position: self.position,
        };
        let raw = match prefix {
            LengthPrefix::U8 => u64::from(probe.read_u8()?),
            LengthPrefix::U16Be => u64::from(probe.read_u16_be()?),
            LengthPrefix::U16Le => u64::from(probe.read_u16_le()?),
            LengthPrefix::U32Be => u64::from(probe.read_u32_be()?),
            LengthPrefix::U32Le => u64::from(probe.read_u32_le()?),
        };
        let length = usize::try_from(raw).map_err(|_| WireError::LengthOverflow {
            offset: self.position,
        })?;
        prefix.checked_size_at(self.position, length, limit)?;
        let bytes = probe.read_bytes(length)?;
        self.position = probe.position;
        Ok(bytes)
    }
}

impl fmt::Debug for ByteCursor<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ByteCursor")
            .field("position", &self.position)
            .field("remaining", &self.remaining())
            .finish_non_exhaustive()
    }
}
