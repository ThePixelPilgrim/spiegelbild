//! Integers and strings.
//!
//! An integer is a QUIC variable-length integer (RFC 9000, section 16): the
//! two top bits of the first byte give its length (1, 2, 4 or 8 bytes), the
//! rest is the value, big-endian, below 2^62.

use crate::message::{EncodeError, ProtocolError};

/// The largest integer the wire carries.
pub(crate) const MAX: u64 = (1 << 62) - 1;

/// The bytes of the shortest form of `value`.
pub(crate) fn shortest_len(value: u64) -> usize {
    match value {
        0..=63 => 1,
        64..=16_383 => 2,
        16_384..=0x3fff_ffff => 4,
        _ => 8,
    }
}

/// Appends `value` in its shortest form.
pub(crate) fn put(out: &mut Vec<u8>, value: u64) -> Result<(), EncodeError> {
    match value {
        0..=63 => out.push(value as u8),
        64..=16_383 => out.extend_from_slice(&(value as u16 | 0x4000).to_be_bytes()),
        16_384..=0x3fff_ffff => out.extend_from_slice(&(value as u32 | 0x8000_0000).to_be_bytes()),
        0x4000_0000..=MAX => out.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes()),
        _ => return Err(EncodeError::IntegerTooLarge(value)),
    }
    Ok(())
}

/// Appends a string: its length, then its bytes.
pub(crate) fn put_string(out: &mut Vec<u8>, text: &str) -> Result<(), EncodeError> {
    put(out, text.len() as u64)?;
    out.extend_from_slice(text.as_bytes());
    Ok(())
}

/// The outcome of reading an integer from the start of some bytes.
pub(crate) enum Parsed {
    /// The value and the number of bytes it took.
    Done(u64, usize),
    /// The bytes end before the integer does.
    Incomplete,
}

/// Reads an integer from the start of `bytes`.
pub(crate) fn parse(bytes: &[u8]) -> Result<Parsed, ProtocolError> {
    let Some(&first) = bytes.first() else {
        return Ok(Parsed::Incomplete);
    };
    let len = 1usize << (first >> 6);
    let Some(rest) = bytes.get(1..len) else {
        return Ok(Parsed::Incomplete);
    };
    let mut value = u64::from(first & 0x3f);
    for &byte in rest {
        value = (value << 8) | u64::from(byte);
    }
    if shortest_len(value) != len {
        return Err(ProtocolError::NonMinimalInteger);
    }
    Ok(Parsed::Done(value, len))
}

/// Reads the fields of one body, front to back.
pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Reader { bytes }
    }

    /// The bytes not yet read.
    pub(crate) fn remaining(&self) -> usize {
        self.bytes.len()
    }

    pub(crate) fn int(&mut self) -> Result<u64, ProtocolError> {
        match parse(self.bytes)? {
            Parsed::Done(value, len) => {
                self.bytes = &self.bytes[len..];
                Ok(value)
            }
            Parsed::Incomplete => Err(ProtocolError::Truncated),
        }
    }

    /// Reads a `count` of entries of which none takes fewer than
    /// `smallest` bytes; one the rest of the body cannot hold, or one over
    /// `limit`, is refused.
    pub(crate) fn count(&mut self, smallest: usize, limit: usize) -> Result<usize, ProtocolError> {
        let count = self.int()?;
        let fits = (self.bytes.len() / smallest) as u64;
        if count > fits {
            return Err(ProtocolError::CountExceedsBody);
        }
        if count > limit as u64 {
            return Err(ProtocolError::TooManyPictures { count, limit });
        }
        Ok(count as usize)
    }

    pub(crate) fn byte(&mut self) -> Result<u8, ProtocolError> {
        let (&byte, rest) = self.bytes.split_first().ok_or(ProtocolError::Truncated)?;
        self.bytes = rest;
        Ok(byte)
    }

    pub(crate) fn bytes(&mut self, len: usize) -> Result<&'a [u8], ProtocolError> {
        if len > self.bytes.len() {
            return Err(ProtocolError::Truncated);
        }
        let (taken, rest) = self.bytes.split_at(len);
        self.bytes = rest;
        Ok(taken)
    }

    /// Reads a string of at most `limit` bytes.
    pub(crate) fn string(&mut self, limit: usize) -> Result<String, ProtocolError> {
        let len = self.int()?;
        if len > limit as u64 {
            return Err(ProtocolError::StringTooLong { len, limit });
        }
        let len = len as usize;
        let bytes = self.bytes(len)?;
        let text = std::str::from_utf8(bytes).map_err(|_| ProtocolError::NotUtf8)?;
        Ok(text.to_string())
    }
}
