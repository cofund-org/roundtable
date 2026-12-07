use crate::spend_verification::frost::{Error, Result};
use chilldkg_rs::crypto::ec::parse_scalar_from_bytes;
use k256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use k256::{ProjectivePoint, Scalar};

pub(crate) fn scalar(bytes: [u8; 32], nonzero: bool) -> Result<Scalar> {
    let value =
        parse_scalar_from_bytes(bytes).map_err(|_| Error::Encoding("scalar out of range"))?;
    if nonzero && bool::from(value.is_zero()) {
        return Err(Error::Encoding("zero scalar"));
    }
    Ok(value)
}
pub(crate) fn point(bytes: &[u8; 33], infinity: bool) -> Result<ProjectivePoint> {
    if infinity && bytes == &[0; 33] {
        return Ok(ProjectivePoint::IDENTITY);
    }
    if bytes[0] != 2 && bytes[0] != 3 {
        return Err(Error::Encoding("compressed point"));
    }
    let encoded =
        k256::EncodedPoint::from_bytes(bytes).map_err(|_| Error::Encoding("point off curve"))?;
    let affine = Option::<k256::AffinePoint>::from(k256::AffinePoint::from_encoded_point(&encoded))
        .ok_or(Error::Encoding("point off curve"))?;
    // Check the canonical encoding before converting to projective coordinates.
    // Converting back just to serialize would pay for a field inversion per point.
    if affine.to_encoded_point(true).as_bytes() != bytes {
        return Err(Error::Encoding("noncanonical point"));
    }
    Ok(ProjectivePoint::from(affine))
}
pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}
impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }
    pub fn take<const N: usize>(&mut self) -> Result<[u8; N]> {
        let end = self
            .at
            .checked_add(N)
            .ok_or(Error::Encoding("length overflow"))?;
        let value = self
            .bytes
            .get(self.at..end)
            .ok_or(Error::Encoding("truncated"))?
            .try_into()
            .map_err(|_| Error::Encoding("length"))?;
        self.at = end;
        Ok(value)
    }
    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take()?))
    }
    pub fn point(&mut self, infinity: bool) -> Result<ProjectivePoint> {
        point(&self.take()?, infinity)
    }
    pub fn scalar(&mut self, nonzero: bool) -> Result<Scalar> {
        scalar(self.take()?, nonzero)
    }
    pub fn finish(self) -> Result<()> {
        if self.at == self.bytes.len() {
            Ok(())
        } else {
            Err(Error::Encoding("trailing bytes"))
        }
    }
}
