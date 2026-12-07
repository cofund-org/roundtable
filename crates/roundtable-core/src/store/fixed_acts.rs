//! Logical fixed signing facts. Restoring these values grants no signing authority.
use super::blob_format::BlobRef;
use crate::motion::{nonce_window::Id, sign_protocol::Plan};

#[cfg(feature = "experimental-tally")]
fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Authority {
    pub baseline: Id,
    pub review: Id,
    pub incarnation: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Act {
    #[cfg(feature = "experimental-tally")]
    #[serde(default, skip_serializing_if = "is_false")]
    pub tally_profile: bool,
    #[cfg(feature = "experimental-tally")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tally: Option<super::tally_private::State>,
    #[cfg(feature = "experimental-tally")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dependencies: Option<BlobRef>,
    pub txid: Id,
    pub proposer: u8,
    pub participants: u32,
    pub payment_facts: Id,
    pub plan: Plan,
    pub authority: Authority,
    pub manifest: BlobRef,
    pub evidence: BlobRef,
    pub result: Option<BlobRef>,
    pub publication: Option<BlobRef>,
    pub released: Option<u64>,
    pub remaining: usize,
    pub consumed: bool,
}

impl Act {
    pub fn native_claims(&self) -> Option<Vec<([u8; 16], u32)>> {
        #[cfg(feature = "experimental-tally")]
        if self.tally_profile {
            return self.tally.as_ref().map(|s| s.native_claims());
        }
        Some(self.plan.claims.clone())
    }

    pub fn refs(&self) -> impl Iterator<Item = &BlobRef> {
        let refs = std::iter::once(&self.manifest)
            .chain(std::iter::once(&self.evidence))
            .chain(self.result.iter())
            .chain(self.publication.iter());
        #[cfg(feature = "experimental-tally")]
        let refs = refs.chain(self.dependencies.iter());
        refs
    }
}
