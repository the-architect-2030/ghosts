//! I2P string and mapping frames shared by RouterInfo and LeaseSet2.
use ghosts_i2p_core::wire::{ByteCursor, TruncatedInput};
use std::collections::BTreeMap;
pub type Options<'a> = BTreeMap<&'a str, &'a str>;
pub(crate) enum Error {
    Truncated,
    InvalidString,
    InvalidMapping,
    DuplicateOption,
}
impl From<TruncatedInput> for Error {
    fn from(_: TruncatedInput) -> Self {
        Self::Truncated
    }
}
pub(crate) fn string<'a>(cursor: &mut ByteCursor<'a>) -> Result<&'a str, Error> {
    let len = cursor.read_u8()?;
    std::str::from_utf8(cursor.read_bytes(len.into())?).map_err(|_| Error::InvalidString)
}

pub(crate) fn mapping<'a>(cursor: &mut ByteCursor<'a>) -> Result<Options<'a>, Error> {
    let len = cursor.read_u16_be()?;
    let mut fields = cursor.subcursor(len.into())?;
    let mut options = Options::new();
    while !fields.is_empty() {
        let key = string(&mut fields)?;
        if key.is_empty() || fields.read_u8()? != b'=' {
            return Err(Error::InvalidMapping);
        }
        let value = string(&mut fields)?;
        if fields.read_u8()? != b';' {
            return Err(Error::InvalidMapping);
        }
        if options.insert(key, value).is_some() {
            return Err(Error::DuplicateOption);
        }
    }
    Ok(options)
}
