//! Factory metadata never recreates a descriptor, decision owner or retirement receipt.
use super::{Label, Unsigned64};
use crate::app::invitation::ReferenceNetwork;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum FactorySetupAction {
    OpenInvitation {
        network: ReferenceNetwork,
        budget_ms: Unsigned64,
    },
    OpenDecisions {
        network: ReferenceNetwork,
        create: bool,
        budget_ms: Unsigned64,
    },
    StageAttempt {
        retirement_id: Label,
    },
    FreshSetup,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum FactorySetupResult {
    /// Original private review is transferred separately; no retrieval authority.
    InvitationOpened {},
    /// This call returned a decision owner. False is not proof of absent history.
    DecisionsOpened { present: bool },
    /// Completion of the original authorized stage, never another retirement permit.
    AttemptStaged { retirement_id: Label },
    /// Existing selected-attempt observation, never global absence or signing authority.
    FreshSetup { fresh: bool },
}

impl FactorySetupAction {
    pub(super) fn matches(&self, result: &FactorySetupResult) -> bool {
        match (self, result) {
            (Self::OpenInvitation { .. }, FactorySetupResult::InvitationOpened {}) => true,
            (Self::OpenDecisions { .. }, FactorySetupResult::DecisionsOpened { .. }) => true,
            (
                Self::StageAttempt { retirement_id },
                FactorySetupResult::AttemptStaged {
                    retirement_id: returned,
                },
            ) => retirement_id == returned,
            (Self::FreshSetup, FactorySetupResult::FreshSetup { .. }) => true,
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests;
