//! Private ChillDKG/FROST signing state for one browser wallet.
use chilldkg_rs::{crypto::ec::compress_default, sign};
use k256::{
    elliptic_curve::{sec1::FromEncodedPoint, PrimeField},
    AffinePoint, EncodedPoint, ProjectivePoint, Scalar,
};
use roundtable::wallet_signer::{FrostNonce, FrostWallet, Refused};
use roundtable_core::spend_verification::frost::Session;
use zeroize::Zeroizing;

pub(super) struct Share(pub(super) Zeroizing<Scalar>);
impl Share {
    pub(super) fn decode(
        bytes: [u8; 32],
    ) -> roundtable_core::spend_verification::frost::Result<Self> {
        Self::from_bytes(Zeroizing::new(bytes))
            .map_err(|_| roundtable_core::spend_verification::frost::Error::KeyMismatch)
    }

    pub(super) fn from_bytes(bytes: Zeroizing<[u8; 32]>) -> Result<Self, Refused> {
        let scalar = Option::<Scalar>::from(Scalar::from_repr((*bytes).into()))
            .filter(|s| *s != Scalar::ZERO)
            .ok_or(Refused)?;
        Ok(Self(Zeroizing::new(scalar)))
    }
}
pub(super) fn point(bytes: [u8; 33]) -> Result<ProjectivePoint, Refused> {
    let enc = EncodedPoint::from_bytes(bytes).map_err(|_| Refused)?;
    Option::<AffinePoint>::from(AffinePoint::from_encoded_point(&enc))
        .map(Into::into)
        .ok_or(Refused)
}
/// The upstream sampler consumes exactly one draw. The seed belongs to the
/// already reserved local nonce slot or proposer attempt.
struct Seed(Option<Zeroizing<[u8; 32]>>);
impl rand_core::CryptoRng for Seed {}
impl rand_core::RngCore for Seed {
    fn next_u32(&mut self) -> u32 {
        unreachable!("the pinned sampler requests one 32-byte seed")
    }
    fn next_u64(&mut self) -> u64 {
        unreachable!("the pinned sampler requests one 32-byte seed")
    }
    fn fill_bytes(&mut self, out: &mut [u8]) {
        out.copy_from_slice(self.0.take().expect("seed consumed once").as_ref());
    }
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(out);
        Ok(())
    }
}
impl FrostWallet for Share {
    fn public_share(&self) -> [u8; 33] {
        compress_default(&(ProjectivePoint::GENERATOR * self.0.as_ref()))
    }
    fn nonce(
        &self,
        seed: [u8; 32],
        extra: &[u8],
        group_key: [u8; 33],
        message: Option<[u8; 32]>,
    ) -> Result<Box<dyn FrostNonce>, Refused> {
        let public = point(self.public_share())?;
        let group = point(group_key)?;
        let (_, nonce) = sign::sample_nonce(
            &mut Seed(Some(Zeroizing::new(seed))),
            Some(&self.0),
            None,
            Some(&public),
            Some(&group),
            message.as_ref().map(|m| m.as_slice()),
            Some(extra),
        )
        .map_err(|_| Refused)?;
        Ok(Box::new(Nonce {
            share: self.0.clone(),
            nonce,
        }))
    }
}
struct Nonce {
    share: Zeroizing<Scalar>,
    nonce: sign::SecNonce,
}
impl FrostNonce for Nonce {
    fn public(&self) -> [u8; 66] {
        let pubnonce = self.nonce.pubnonce();
        let mut bytes = [0; 66];
        bytes[..33].copy_from_slice(&compress_default(&pubnonce.R1));
        bytes[33..].copy_from_slice(&compress_default(&pubnonce.R2));
        bytes
    }
    fn sign(mut self: Box<Self>, seat: u8, session: &Session) -> Result<[u8; 32], Refused> {
        let id = usize::from(seat);
        let (group, nonces, message, tweaks) = session.signing_inputs();
        if group.pubshares.get(id) != Some(&(ProjectivePoint::GENERATOR * self.share.as_ref()))
            || !nonces
                .iter()
                .any(|(i, n)| *i == id && *n == self.nonce.pubnonce())
        {
            return Err(Refused);
        }
        let partial = sign::partial_sign(
            id,
            group.t,
            &self.share,
            &group.pubshares,
            &group.threshold_pubkey,
            &mut self.nonce,
            nonces,
            message,
            tweaks,
        )
        .map_err(|_| Refused)?;
        Ok(partial.to_bytes().into())
    }
}
