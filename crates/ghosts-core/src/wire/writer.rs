use super::{LengthPrefix, WireError};
use std::fmt;

/// Allocation-free writer bounded by a caller-owned output slice.
/// Every operation either writes the entire field or changes neither bytes nor
/// position. Debug output excludes the buffer contents. `written()` returns only
/// initialized-by-this-writer bytes, not the unused buffer tail.
pub struct ByteWriter<'a> {
    output: &'a mut [u8],
    position: usize,
}

impl<'a> ByteWriter<'a> {
    /// Starts at offset zero without clearing or changing the supplied buffer.
    pub fn new(output: &'a mut [u8]) -> Self {
        Self {
            output,
            position: 0,
        }
    }

    /// Number of bytes successfully written.
    pub fn position(&self) -> usize {
        self.position
    }

    /// Unused output capacity.
    pub fn remaining(&self) -> usize {
        self.output.len() - self.position
    }

    /// Borrows only bytes successfully written by this writer.
    pub fn written(&self) -> &[u8] {
        &self.output[..self.position]
    }

    /// Writes an entire slice. An insufficient buffer is unchanged.
    pub fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), WireError> {
        let error = self.capacity_error(bytes.len());
        let target = self
            .output
            .get_mut(self.position..)
            .and_then(|rest| rest.get_mut(..bytes.len()))
            .ok_or(error)?;
        target.copy_from_slice(bytes);
        self.position += bytes.len();
        Ok(())
    }

    /// Writes one byte atomically.
    pub fn write_u8(&mut self, value: u8) -> Result<(), WireError> {
        self.write_bytes(&[value])
    }

    /// Writes an unsigned 16-bit big-endian integer.
    pub fn write_u16_be(&mut self, value: u16) -> Result<(), WireError> {
        self.write_bytes(&value.to_be_bytes())
    }

    /// Writes an unsigned 16-bit little-endian integer.
    pub fn write_u16_le(&mut self, value: u16) -> Result<(), WireError> {
        self.write_bytes(&value.to_le_bytes())
    }

    /// Writes an unsigned 32-bit big-endian integer.
    pub fn write_u32_be(&mut self, value: u32) -> Result<(), WireError> {
        self.write_bytes(&value.to_be_bytes())
    }

    /// Writes an unsigned 32-bit little-endian integer.
    pub fn write_u32_le(&mut self, value: u32) -> Result<(), WireError> {
        self.write_bytes(&value.to_le_bytes())
    }

    /// Writes an unsigned 64-bit big-endian integer.
    pub fn write_u64_be(&mut self, value: u64) -> Result<(), WireError> {
        self.write_bytes(&value.to_be_bytes())
    }

    /// Writes an unsigned 64-bit little-endian integer.
    pub fn write_u64_le(&mut self, value: u64) -> Result<(), WireError> {
        self.write_bytes(&value.to_le_bytes())
    }

    /// Writes a prefix and payload atomically after checking the field limit,
    /// prefix range, total size and output capacity. No length-based allocation.
    pub fn write_length_prefixed(
        &mut self,
        prefix: LengthPrefix,
        bytes: &[u8],
        limit: usize,
    ) -> Result<(), WireError> {
        let total = prefix.checked_size_at(self.position, bytes.len(), limit)?;
        let error = self.capacity_error(total);
        let target = self
            .output
            .get_mut(self.position..)
            .and_then(|rest| rest.get_mut(..total))
            .ok_or(error)?;
        let (header, payload) = target.split_at_mut(prefix.width());
        // checked_size_at proved that the length fits the selected prefix.
        match prefix {
            LengthPrefix::U8 => header.copy_from_slice(&[bytes.len() as u8]),
            LengthPrefix::U16Be => header.copy_from_slice(&(bytes.len() as u16).to_be_bytes()),
            LengthPrefix::U16Le => header.copy_from_slice(&(bytes.len() as u16).to_le_bytes()),
            LengthPrefix::U32Be => header.copy_from_slice(&(bytes.len() as u32).to_be_bytes()),
            LengthPrefix::U32Le => header.copy_from_slice(&(bytes.len() as u32).to_le_bytes()),
        }
        payload.copy_from_slice(bytes);
        self.position += total;
        Ok(())
    }

    fn capacity_error(&self, needed: usize) -> WireError {
        WireError::OutputTooSmall {
            offset: self.position,
            needed,
            remaining: self.remaining(),
        }
    }
}

impl fmt::Debug for ByteWriter<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ByteWriter")
            .field("position", &self.position)
            .field("remaining", &self.remaining())
            .finish_non_exhaustive()
    }
}
