use std::fmt;

/// A read requested more bytes than remain in the input.
/// Contains only lengths and the read's starting offset, never input bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TruncatedInput {
    /// Offset relative to the cursor's original slice.
    pub offset: usize,
    /// Total bytes requested, not the shortfall.
    pub needed: usize,
    /// Bytes available at the offset.
    pub remaining: usize,
}

impl fmt::Display for TruncatedInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "truncated input at offset {}: needed {} bytes, {} remaining",
            self.offset, self.needed, self.remaining
        )
    }
}

impl std::error::Error for TruncatedInput {}

/// Checked wire operation failures. Diagnostics never include input/output bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    /// A field or its prefix was truncated.
    Truncated(TruncatedInput),
    /// A write exceeded the caller-supplied output buffer.
    OutputTooSmall {
        /// Write start offset.
        offset: usize,
        /// Total bytes required for this operation.
        needed: usize,
        /// Output bytes available at that offset.
        remaining: usize,
    },
    /// A length exceeded the field policy or prefix representation.
    LimitExceeded {
        /// Field start offset (zero for standalone size calculation).
        offset: usize,
        /// Payload length requested or decoded.
        length: usize,
        /// Effective maximum, including the prefix's representable range.
        limit: usize,
    },
    /// A length conversion or prefix-plus-payload size overflowed.
    LengthOverflow {
        /// Field start offset (zero for standalone size calculation).
        offset: usize,
    },
    /// A checkpoint belongs to a different slice range.
    InvalidCheckpoint {
        /// Unchanged cursor position.
        offset: usize,
    },
    /// A parser required complete consumption but bytes remain.
    TrailingBytes {
        /// First unread offset.
        offset: usize,
        /// Number of unread bytes.
        remaining: usize,
    },
    /// A fixed-size value was constructed from the wrong number of bytes.
    InvalidLength {
        /// Required size.
        expected: usize,
        /// Supplied size.
        actual: usize,
    },
}

impl From<TruncatedInput> for WireError {
    fn from(error: TruncatedInput) -> Self {
        Self::Truncated(error)
    }
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated(error) => error.fmt(f),
            Self::OutputTooSmall {
                offset,
                needed,
                remaining,
            } => write!(
                f,
                "output too small at offset {offset}: needed {needed} bytes, {remaining} remaining"
            ),
            Self::LimitExceeded {
                offset,
                length,
                limit,
            } => write!(
                f,
                "field at offset {offset}: length {length} exceeds limit {limit}"
            ),
            Self::LengthOverflow { offset } => write!(f, "length overflow at offset {offset}"),
            Self::InvalidCheckpoint { offset } => {
                write!(f, "invalid checkpoint at offset {offset}")
            }
            Self::TrailingBytes { offset, remaining } => write!(
                f,
                "trailing bytes at offset {offset}: {remaining} remaining"
            ),
            Self::InvalidLength { expected, actual } => write!(
                f,
                "invalid fixed length: expected {expected} bytes, got {actual}"
            ),
        }
    }
}

impl std::error::Error for WireError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Truncated(error) => Some(error),
            _ => None,
        }
    }
}
