use super::*;
/// Original, untweaked ChillDKG share. Export only into protected local custody.
pub struct SecretShare(pub(crate) Zeroizing<Scalar>);
impl SecretShare {
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self> {
        let bytes = Zeroizing::new(bytes);
        Ok(Self(Zeroizing::new(scalar(*bytes, true)?)))
    }
    pub fn to_secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.0.to_bytes().into())
    }
    pub fn public_share(&self) -> [u8; 33] {
        compress_default(&(ProjectivePoint::GENERATOR * self.0.as_ref()))
    }
}
