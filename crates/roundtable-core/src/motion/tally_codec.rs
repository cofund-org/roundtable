//! Bounded canonical public encodings. None of these types grants private authority.
use bitcoin::hashes::{sha256, Hash};

pub type Id = [u8; 32];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Encoding,
    Bounds,
    Binding,
    Unsupported,
    Proof,
    Entropy,
}

pub fn tagged(label: &[u8], bytes: &[u8]) -> Id {
    let tag = sha256::Hash::hash(label).to_byte_array();
    let mut input = Vec::with_capacity(64 + bytes.len());
    input.extend(tag);
    input.extend(tag);
    input.extend(bytes);
    sha256::Hash::hash(&input).to_byte_array()
}

pub struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}
impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8], max: usize) -> Result<Self, Error> {
        if bytes.len() > max {
            return Err(Error::Bounds);
        }
        Ok(Self { bytes, at: 0 })
    }
    pub fn take(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let end = self.at.checked_add(len).ok_or(Error::Bounds)?;
        let bytes = self.bytes.get(self.at..end).ok_or(Error::Encoding)?;
        self.at = end;
        Ok(bytes)
    }
    pub fn fixed<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        self.take(N)?.try_into().map_err(|_| Error::Encoding)
    }
    pub fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    pub fn u16(&mut self) -> Result<u16, Error> {
        Ok(u16::from_be_bytes(self.fixed()?))
    }
    pub fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(self.fixed()?))
    }
    pub fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_be_bytes(self.fixed()?))
    }
    pub fn end(self) -> Result<(), Error> {
        if self.at == self.bytes.len() {
            Ok(())
        } else {
            Err(Error::Encoding)
        }
    }
}
