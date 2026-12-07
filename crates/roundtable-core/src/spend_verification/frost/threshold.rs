use crate::spend_verification::frost::{
    wire::{point, scalar},
    Error, Result, MAX_PARTICIPANTS,
};
use chilldkg_rs::crypto::ec::compress_default;
use k256::{ProjectivePoint, Scalar};
use zeroize::Zeroizing;

/// All public shares are required by the Roundtable profile. Validation covers
/// every share, including members outside the selected signing subset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThresholdInfo {
    threshold: u32,
    root: [u8; 33],
    pubshares: Vec<[u8; 33]>,
}
impl ThresholdInfo {
    pub fn new(threshold: u32, root: [u8; 33], pubshares: Vec<[u8; 33]>) -> Result<Self> {
        let n = pubshares.len();
        let t = threshold as usize;
        if t == 0 || t > n || n > MAX_PARTICIPANTS {
            return Err(Error::Parameters("1 <= t <= n <= 128"));
        }
        let p = point(&root, false)?;
        let points = pubshares
            .iter()
            .map(|v| point(v, false))
            .collect::<Result<Vec<_>>>()?;
        for i in t..n {
            if interpolate(&points[..t], i as i64)? != points[i] {
                return Err(Error::KeyMismatch);
            }
        }
        if interpolate(&points[..t], -1)? != p {
            return Err(Error::KeyMismatch);
        }
        Ok(Self {
            threshold,
            root,
            pubshares,
        })
    }
    pub fn threshold(&self) -> u32 {
        self.threshold
    }
    pub fn participant_count(&self) -> usize {
        self.pubshares.len()
    }
    pub fn root(&self) -> [u8; 33] {
        self.root
    }
    pub fn public_shares(&self) -> &[[u8; 33]] {
        &self.pubshares
    }
    /// Check a wallet's public verification share against the certified roster.
    pub fn validate_public_share(&self, id: u32, share: [u8; 33]) -> Result<()> {
        if self.pubshares.get(id as usize) != Some(&share) {
            return Err(Error::KeyMismatch);
        }
        Ok(())
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn validate_share(&self, id: u32, share: &SecretShare) -> Result<()> {
        if self.pubshares.get(id as usize) != Some(&share.public_share()) {
            return Err(Error::KeyMismatch);
        }
        Ok(())
    }
    pub(crate) fn root_point(&self) -> Result<ProjectivePoint> {
        point(&self.root, false)
    }
    pub(crate) fn points(&self) -> Result<Vec<ProjectivePoint>> {
        self.pubshares.iter().map(|p| point(p, false)).collect()
    }
}
fn interpolate(base: &[ProjectivePoint], x: i64) -> Result<ProjectivePoint> {
    let signed = |v: i64| {
        if v < 0 {
            -Scalar::from((-v) as u64)
        } else {
            Scalar::from(v as u64)
        }
    };
    let mut out = ProjectivePoint::IDENTITY;
    for (i, p) in base.iter().enumerate() {
        let mut num = Scalar::ONE;
        let mut den = Scalar::ONE;
        for j in 0..base.len() {
            if i != j {
                num *= signed(x - j as i64);
                den *= signed(i as i64 - j as i64);
            }
        }
        let inv = Option::<Scalar>::from(den.invert())
            .ok_or(Error::Parameters("duplicate interpolation coordinate"))?;
        out += *p * (num * inv);
    }
    Ok(out)
}

#[cfg(any(test, feature = "test-support"))]
#[path = "../../../tests/support/frost_share.rs"]
mod fixture;
#[cfg(any(test, feature = "test-support"))]
pub use fixture::SecretShare;
