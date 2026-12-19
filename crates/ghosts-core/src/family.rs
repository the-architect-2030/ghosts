//! Bounded router-family name and list normalization shared by configuration,
//! RouterInfo verification and trust policy.
//!
//! Names are ASCII case-insensitive, normalized to lowercase, at most 68 bytes
//! (matching i2pd's `family || ident_hash` 100-byte signed buffer), and contain
//! only `[a-z0-9._-]`. Lists are comma-separated, bounded to 64 unique names.

use std::collections::BTreeSet;

pub const MAX_FAMILY_NAME_LEN: usize = 68;
pub const MAX_TRUSTED_FAMILIES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FamilyNameError {
    Empty,
    TooLong,
    InvalidCharacter,
    TooMany,
    Duplicate,
}

impl std::fmt::Display for FamilyNameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "family name: {self:?}")
    }
}
impl std::error::Error for FamilyNameError {}

/// Normalize one family name to canonical lowercase.
pub fn normalize_name(value: &str) -> Result<String, FamilyNameError> {
    if value.is_empty() {
        return Err(FamilyNameError::Empty);
    }
    if value.len() > MAX_FAMILY_NAME_LEN {
        return Err(FamilyNameError::TooLong);
    }
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        let lower = byte.to_ascii_lowercase();
        if !(lower.is_ascii_lowercase()
            || lower.is_ascii_digit()
            || matches!(lower, b'.' | b'_' | b'-'))
        {
            return Err(FamilyNameError::InvalidCharacter);
        }
        out.push(char::from(lower));
    }
    if out == "." || out == ".." {
        return Err(FamilyNameError::InvalidCharacter);
    }
    Ok(out)
}

/// Parse a comma-separated trusted-family list and return canonical names in
/// input order.
pub fn parse_list(value: &str) -> Result<Vec<String>, FamilyNameError> {
    if value.is_empty() {
        return Ok(Vec::new());
    }
    let mut names = Vec::new();
    let mut seen = BTreeSet::new();
    for entry in value.split(',') {
        let entry = entry.trim();
        if entry.is_empty() || entry.len() > MAX_FAMILY_NAME_LEN {
            return Err(if entry.is_empty() {
                FamilyNameError::Empty
            } else {
                FamilyNameError::TooLong
            });
        }
        if names.len() >= MAX_TRUSTED_FAMILIES {
            return Err(FamilyNameError::TooMany);
        }
        let name = normalize_name(entry)?;
        if !seen.insert(name.clone()) {
            return Err(FamilyNameError::Duplicate);
        }
        names.push(name);
    }
    Ok(names)
}

/// Canonical comma-separated representation of a trusted-family list.
pub fn canonical_list(value: &str) -> Result<String, FamilyNameError> {
    Ok(parse_list(value)?.join(","))
}
