//! Full owner evidence in a payment plan. Public layout identities never
//! substitute for native journal/marker allocations.
use super::{Error, Id};
use crate::motion::{
    nonce_window::{Descriptor, Offer, Scope, WindowId},
    signing_layout::Window,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ManifestOffer {
    Legacy(Offer),
    #[cfg(feature = "experimental-tally")]
    Tally(crate::motion::tally_nonce::Offer),
}
impl From<Offer> for ManifestOffer {
    fn from(offer: Offer) -> Self {
        Self::Legacy(offer)
    }
}
impl ManifestOffer {
    pub fn version(&self) -> u8 {
        match self {
            Self::Legacy(_) => 1,
            #[cfg(feature = "experimental-tally")]
            Self::Tally(_) => 2,
        }
    }
    pub fn scope(&self) -> Scope {
        match self {
            Self::Legacy(o) => o.descriptor.scope.clone(),
            #[cfg(feature = "experimental-tally")]
            Self::Tally(o) => Scope {
                wallet: o.header.wallet,
                configuration: o.header.configuration,
                owner: o.header.owner_seal,
                proposer: o.header.proposer,
                scheme: o.header.scheme,
            },
        }
    }
    pub fn count(&self) -> u8 {
        match self {
            Self::Legacy(o) => o.descriptor.count,
            #[cfg(feature = "experimental-tally")]
            Self::Tally(o) => o.header.count,
        }
    }
    pub fn nonces(&self) -> &[[u8; 66]] {
        match self {
            Self::Legacy(o) => &o.nonces,
            #[cfg(feature = "experimental-tally")]
            Self::Tally(o) => &o.pairs,
        }
    }
    pub fn window_commitment(&self) -> Result<Id, Error> {
        match self {
            Self::Legacy(o) if o.descriptor.valid() => Ok(o.descriptor.commitment()),
            Self::Legacy(_) => Err(Error::Binding),
            #[cfg(feature = "experimental-tally")]
            Self::Tally(o) => o.header.id().map_err(|_| Error::Binding),
        }
    }
    pub fn id(&self) -> Result<WindowId, Error> {
        Ok(self.window_commitment()?[..16]
            .try_into()
            .expect("digest prefix"))
    }
    pub fn layout(&self) -> Result<Window, Error> {
        Ok(Window {
            scope: self.scope(),
            id: self.id()?,
            count: self.count(),
        })
    }
    pub fn commitment(&self) -> Option<Id> {
        match self {
            Self::Legacy(o) => o.commitment(),
            #[cfg(feature = "experimental-tally")]
            Self::Tally(o) => Some(crate::motion::tally_codec::tagged(
                b"Roundtable/Tally/v2/offer",
                &o.unsigned().ok()?,
            )),
        }
    }
    /// Verify one offer against its scope derived from the complete layout.
    pub fn verify_for_profile(
        &self,
        profile: &crate::motion::signing_layout::Profile,
        scope: &Scope,
    ) -> Result<(), Error> {
        #[cfg(feature = "experimental-tally")]
        if let Self::Tally(offer) = self {
            if profile.owners.get(offer.header.owner as usize) != Some(&scope.owner) {
                return Err(Error::Binding);
            }
        }
        #[cfg(not(feature = "experimental-tally"))]
        let _ = profile;
        if !self.verify(scope) {
            return Err(Error::Proof);
        }
        Ok(())
    }
    pub fn verify(&self, scope: &Scope) -> bool {
        match self {
            Self::Legacy(o) => o.verify(scope),
            #[cfg(feature = "experimental-tally")]
            Self::Tally(o) => self.scope() == *scope && o.verify().is_ok(),
        }
    }
    /// Explicit legacy-only entry; never invent a host descriptor for Tally.
    pub fn legacy_descriptor(&self) -> Result<&Descriptor, Error> {
        match self {
            Self::Legacy(o) => Ok(&o.descriptor),
            #[cfg(feature = "experimental-tally")]
            Self::Tally(_) => Err(Error::Binding),
        }
    }
    pub fn legacy_offer(&self) -> Result<&Offer, Error> {
        match self {
            Self::Legacy(o) => Ok(o),
            #[cfg(feature = "experimental-tally")]
            Self::Tally(_) => Err(Error::Binding),
        }
    }
    /// Mutable access to a legacy public offer; this is not a verified plan.
    pub fn legacy_offer_mut(&mut self) -> Result<&mut Offer, Error> {
        match self {
            Self::Legacy(o) => Ok(o),
            #[cfg(feature = "experimental-tally")]
            Self::Tally(_) => Err(Error::Binding),
        }
    }
}
