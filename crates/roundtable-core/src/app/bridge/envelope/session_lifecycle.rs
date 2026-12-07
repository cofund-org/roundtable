//! Public factory intent only; original destinations, custody, files and sessions stay host-owned.
use super::{required_option, Error, Unsigned64};
use crate::app::{invitation::ReferenceNetwork, observations::WalletKind};
use serde::{Deserialize, Serialize};
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum SessionLifecycleAction {
    Open {
        budget_ms: Unsigned64,
    },
    CreateSoftware {
        network: ReferenceNetwork,
        wallet_kind: WalletKind,
        name: String,
        #[serde(deserialize_with = "required_option")]
        own_label: Option<String>,
        members: u32,
        threshold: u32,
        formation: Vec<String>,
        wallet: Vec<String>,
    },

    Restore,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum SessionLifecycleResult {
    /// Whether this original open returned a live session, not proof of an empty destination.
    Opened {
        present: bool,
    },
    /// Private original session is transferred separately. No activation or replay permission.
    Created {},
    Restored {},
}
impl SessionLifecycleAction {
    pub(super) fn validate(&self) -> Result<(), Error> {
        if let Self::CreateSoftware {
            formation, wallet, ..
        } = self
        {
            if formation.len() > super::MAX_COLLECTION_ITEMS
                || wallet.len() > super::MAX_COLLECTION_ITEMS
            {
                return Err(Error::Size);
            }
        }
        Ok(())
    }
    pub(super) fn matches(&self, result: &SessionLifecycleResult) -> bool {
        matches!(
            (self, result),
            (Self::Open { .. }, SessionLifecycleResult::Opened { .. })
                | (
                    Self::CreateSoftware { .. },
                    SessionLifecycleResult::Created {}
                )
                | (Self::Restore, SessionLifecycleResult::Restored {})
        )
    }
}
#[cfg(test)]
mod tests;
