//! Canonical, deterministic binary encoding (Specs §0: "un seul encodage valide par objet").
//!
//! Rules:
//! - integers are little-endian and fixed-width;
//! - fixed-size fields (digests, keys, signatures) are written verbatim;
//! - variable-length byte strings carry a `u32` little-endian length prefix;
//! - decoding is **strict**: [`Decode::decode_all`] rejects trailing bytes, so every
//!   value has exactly one valid encoding — a prerequisite for signatures and hashes.

use core::fmt;

use wolf_crypto::{
    Address, Hash, PublicKey, Signature, ADDRESS_LEN, PUBLIC_KEY_LEN, SIGNATURE_LEN,
};

/// Errors from decoding untrusted bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodecError {
    /// Not enough bytes remained to read the requested value.
    UnexpectedEof,
    /// Bytes remained after a value was fully decoded (non-canonical).
    TrailingBytes,
    /// A discriminant byte did not match any known variant.
    UnknownTag(u8),
    /// A length prefix overflowed or exceeded the remaining buffer.
    InvalidLength,
    /// A byte string was not valid UTF-8 where text was expected.
    InvalidUtf8,
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CodecError::UnexpectedEof => f.write_str("unexpected end of input"),
            CodecError::TrailingBytes => f.write_str("trailing bytes after value (non-canonical)"),
            CodecError::UnknownTag(t) => write!(f, "unknown tag byte 0x{t:02x}"),
            CodecError::InvalidLength => f.write_str("invalid length prefix"),
            CodecError::InvalidUtf8 => f.write_str("invalid UTF-8 in text field"),
        }
    }
}

impl std::error::Error for CodecError {}

// ------------------------------- traits ---------------------------------

/// Serialize into the canonical byte encoding.
pub trait Encode {
    /// Append the canonical encoding of `self` to `out`.
    fn encode(&self, out: &mut Vec<u8>);

    /// Convenience: encode into a fresh `Vec`.
    fn encode_to_vec(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode(&mut out);
        out
    }
}

/// Deserialize from the canonical byte encoding.
pub trait Decode: Sized {
    /// Decode one value, advancing the reader.
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError>;

    /// Decode one value from a full buffer, requiring every byte to be consumed.
    fn decode_all(bytes: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(bytes);
        let value = Self::decode(&mut r)?;
        r.finish()?;
        Ok(value)
    }
}

// ------------------------------ writers ---------------------------------

/// Append a `u8`.
pub fn write_u8(out: &mut Vec<u8>, v: u8) {
    out.push(v);
}
/// Append a little-endian `u16`.
pub fn write_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}
/// Append a little-endian `u32`.
pub fn write_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}
/// Append a little-endian `u64`.
pub fn write_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}
/// Append a little-endian `u128`.
pub fn write_u128(out: &mut Vec<u8>, v: u128) {
    out.extend_from_slice(&v.to_le_bytes());
}
/// Append a length-prefixed byte string (`u32` length + bytes).
pub fn write_bytes(out: &mut Vec<u8>, b: &[u8]) {
    write_u32(out, b.len() as u32);
    out.extend_from_slice(b);
}
/// Append a length-prefixed UTF-8 string.
pub fn write_string(out: &mut Vec<u8>, s: &str) {
    write_bytes(out, s.as_bytes());
}

// ------------------------------ reader ----------------------------------

/// A strict, position-tracking cursor over a byte slice.
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    /// Create a reader over `buf`.
    pub fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }

    /// Number of unread bytes.
    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// Assert the whole buffer was consumed (canonical decoding).
    pub fn finish(self) -> Result<(), CodecError> {
        if self.pos == self.buf.len() {
            Ok(())
        } else {
            Err(CodecError::TrailingBytes)
        }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], CodecError> {
        let end = self.pos.checked_add(n).ok_or(CodecError::InvalidLength)?;
        if end > self.buf.len() {
            return Err(CodecError::UnexpectedEof);
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    /// Read a `u8`.
    pub fn read_u8(&mut self) -> Result<u8, CodecError> {
        Ok(self.take(1)?[0])
    }
    /// Read a little-endian `u16`.
    pub fn read_u16(&mut self) -> Result<u16, CodecError> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }
    /// Read a little-endian `u32`.
    pub fn read_u32(&mut self) -> Result<u32, CodecError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    /// Read a little-endian `u64`.
    pub fn read_u64(&mut self) -> Result<u64, CodecError> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    /// Read a little-endian `u128`.
    pub fn read_u128(&mut self) -> Result<u128, CodecError> {
        Ok(u128::from_le_bytes(self.take(16)?.try_into().unwrap()))
    }
    /// Read a fixed-size byte array.
    pub fn read_array<const N: usize>(&mut self) -> Result<[u8; N], CodecError> {
        Ok(self.take(N)?.try_into().unwrap())
    }
    /// Read a length-prefixed byte string.
    pub fn read_bytes(&mut self) -> Result<Vec<u8>, CodecError> {
        let len = self.read_u32()? as usize;
        Ok(self.take(len)?.to_vec())
    }
    /// Read a length-prefixed UTF-8 string.
    pub fn read_string(&mut self) -> Result<String, CodecError> {
        let bytes = self.read_bytes()?;
        String::from_utf8(bytes).map_err(|_| CodecError::InvalidUtf8)
    }
}

// ------------------- Encode/Decode for crypto types ---------------------
// The orphan rule permits these: the traits are local to this crate.

impl Encode for Hash {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.as_bytes());
    }
}
impl Decode for Hash {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        Ok(Hash::from_bytes(r.read_array::<{ Hash::LEN }>()?))
    }
}

impl Encode for Address {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.as_bytes());
    }
}
impl Decode for Address {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        Ok(Address::from_bytes(r.read_array::<ADDRESS_LEN>()?))
    }
}

impl Encode for PublicKey {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.as_bytes());
    }
}
impl Decode for PublicKey {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        Ok(PublicKey::from_bytes(r.read_array::<PUBLIC_KEY_LEN>()?))
    }
}

impl Encode for Signature {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.as_bytes());
    }
}
impl Decode for Signature {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        Ok(Signature::from_bytes(r.read_array::<SIGNATURE_LEN>()?))
    }
}
