//! Randomized BIP445 signing; deterministic and counter modes are not exposed.
use crate::spend_verification::frost::{
    wire::{point, scalar},
    Error, Result, ThresholdInfo,
};
use chilldkg_rs::{
    crypto::ec::compress_default,
    crypto::tweak::TweakContext,
    sign::{self, CoordinatorState},
};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tweak {
    pub scalar: [u8; 32],
    pub xonly: bool,
}
impl Tweak {
    fn backend(self) -> sign::Tweak {
        sign::Tweak {
            value: self.scalar,
            is_xonly: self.xonly,
        }
    }
}
fn backend_tweaks(tweaks: &[Tweak]) -> Vec<sign::Tweak> {
    tweaks.iter().copied().map(Tweak::backend).collect()
}
pub fn tweaked_key(root: [u8; 33], tweaks: &[Tweak]) -> Result<[u8; 33]> {
    Ok(TweakContext::new(point(&root, false)?)
        .apply_all(&backend_tweaks(tweaks))?
        .compressed_pubkey())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicNonce(pub(crate) sign::PubNonce);
impl PublicNonce {
    pub fn from_bytes(bytes: [u8; 66]) -> Result<Self> {
        let a = bytes[..33]
            .try_into()
            .map_err(|_| Error::Encoding("nonce length"))?;
        let b = bytes[33..]
            .try_into()
            .map_err(|_| Error::Encoding("nonce length"))?;
        Ok(Self(sign::PubNonce {
            R1: point(&a, false)?,
            R2: point(&b, false)?,
        }))
    }
    pub fn to_bytes(&self) -> [u8; 66] {
        let mut out = [0; 66];
        out[..33].copy_from_slice(&compress_default(&self.0.R1));
        out[33..].copy_from_slice(&compress_default(&self.0.R2));
        out
    }
}

/// Aggregate public nonce encoding admits infinity in either aggregate component.
pub fn aggregate_nonces(nonces: &[PublicNonce]) -> [u8; 66] {
    let (a, b) = sign::aggr_pubnonces(nonces.iter().map(|n| &n.0));
    let mut out = [0; 66];
    out[..33].copy_from_slice(&compress_default(&a));
    out[33..].copy_from_slice(&compress_default(&b));
    out
}

/// Immutable common signing package. The caller authenticates each map entry and
/// journals agreement over the full map as well as the context before signing.
pub struct Session {
    info: ThresholdInfo,
    nonces: Vec<(usize, sign::PubNonce)>,
    tweaks: Vec<sign::Tweak>,
    message: Vec<u8>,
    verifier: sign::CoordinatorInitialState,
}
impl Session {
    pub fn new(
        info: ThresholdInfo,
        pubnonces: Vec<(u32, PublicNonce)>,
        tweaks: Vec<Tweak>,
        message: Vec<u8>,
    ) -> Result<Self> {
        if pubnonces.len() < (info.threshold() as usize)
            || pubnonces.len() > info.participant_count()
        {
            return Err(Error::Parameters("invalid signing subset size"));
        }
        let mut ids = Vec::with_capacity(pubnonces.len());
        for (id, _) in &pubnonces {
            if *id as usize >= info.participant_count() || ids.contains(id) {
                return Err(Error::Parameters("duplicate or unknown signer"));
            }
            ids.push(*id);
        }
        let verifier = sign::CoordinatorInitialState {
            t: info.threshold() as usize,
            threshold_pubkey: info.root_point()?,
            pubshares: info.points()?,
        };
        let tweaks = backend_tweaks(&tweaks);
        sign::signing_pubkey(&verifier.threshold_pubkey, &tweaks)?;
        Ok(Self {
            info,
            nonces: pubnonces
                .into_iter()
                .map(|(id, p)| (id as usize, p.0))
                .collect(),
            tweaks,
            message,
            verifier,
        })
    }
    pub fn output_key(&self) -> Result<[u8; 33]> {
        Ok(compress_default(&sign::signing_pubkey(
            &self.verifier.threshold_pubkey,
            &self.tweaks,
        )?))
    }
    /// Public information required by a participant to sign this specific session.
    pub fn signing_inputs(
        &self,
    ) -> (
        &sign::CoordinatorInitialState,
        &[(usize, sign::PubNonce)],
        &[u8],
        &[sign::Tweak],
    ) {
        (&self.verifier, &self.nonces, &self.message, &self.tweaks)
    }

    pub fn verify_partial(&self, id: u32, partial: [u8; 32]) -> Result<()> {
        let ids = self.nonces.iter().map(|(i, _)| *i).collect::<Vec<_>>();
        sign::validate_signers(
            self.verifier.t,
            &self.verifier.pubshares,
            &self.verifier.threshold_pubkey,
            &ids,
        )?;
        let nonce = self
            .nonces
            .iter()
            .find(|(i, _)| *i == id as usize)
            .ok_or(Error::ContributionMismatch)?;
        let ctx = TweakContext::new(self.verifier.threshold_pubkey).apply_all(&self.tweaks)?;
        let (b, r) = sign::coordinator::verify::signing_nonce(
            &ids,
            sign::aggr_pubnonces(self.nonces.iter().map(|(_, n)| n)),
            &ctx,
            &self.message,
        )?;
        let e = sign::coordinator::verify::challenge(&r, &ctx, &self.message)?;
        sign::partial_verify(
            &scalar(partial, false)?,
            id as usize,
            &nonce.1,
            &self.verifier.pubshares[id as usize],
            &ids,
            &ctx,
            b,
            &r,
            e,
        )?;
        Ok(())
    }
    pub fn aggregate(&self, partials: &[(u32, [u8; 32])]) -> Result<[u8; 64]> {
        if partials.len() != self.nonces.len() {
            return Err(Error::ContributionMismatch);
        }
        let mut result = Vec::with_capacity(partials.len());
        let mut seen = Vec::new();
        for (id, partial) in partials {
            if seen.contains(id) {
                return Err(Error::ContributionMismatch);
            }
            seen.push(*id);
            let (_, nonce) = self
                .nonces
                .iter()
                .find(|(i, _)| *i == *id as usize)
                .ok_or(Error::ContributionMismatch)?;
            result.push((*id as usize, nonce.clone(), scalar(*partial, false)?));
        }
        let (state, _) = self.verifier.clone().next(self.nonces.clone())?;
        let (_, sig) = state.ok_or(Error::ContributionMismatch)?.next((
            result.into_iter().map(|(i, _, s)| (i, s)).collect(),
            self.message.clone(),
            self.tweaks.clone(),
        ))?;
        sign::verify(
            &self.verifier.threshold_pubkey,
            sig,
            &self.message,
            &self.tweaks,
        )?;
        Ok(sig)
    }
}

#[cfg(any(test, feature = "test-support"))]
#[path = "../../../tests/support/frost_nonce.rs"]
mod frost_nonce;
#[cfg(any(test, feature = "test-support"))]
pub use frost_nonce::{nonce_gen, nonce_preprocess, SecretNonce};
