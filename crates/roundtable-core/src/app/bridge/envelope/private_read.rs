//! Request metadata for private host delivery. Recovery words never enter this envelope.
use crate::app::local::{Action, ProposalQuery};
use serde::{Deserialize, Serialize};
#[cfg(test)]
mod tests;
#[derive(Serialize, Deserialize)]
#[serde(remote = "Action", deny_unknown_fields)]
pub(super) enum PrivateAction {
    #[serde(skip)]
    ApproveFormation {
        candidate_id: String,
    },
    #[serde(skip)]
    RejectFormation,
    #[serde(skip)]
    RetryFormation,
    #[serde(skip)]
    ResumeDelivery,
    #[serde(skip)]
    Republish {
        txid: String,
    },
    #[serde(skip)]
    CheckSavedSignatures {
        txid: String,
    },
    #[serde(skip)]
    Hide {
        txid: String,
    },
    #[serde(skip)]
    Restore {
        txid: String,
    },
    #[serde(skip)]
    AcknowledgeClosures {
        high_water: u64,
    },
    #[serde(skip)]
    Snapshot,
    #[serde(skip)]
    RefreshExecution,
    SoftwareCustodyWords,
    #[serde(skip)]
    PublicDescriptors,
    #[serde(skip)]
    PublicAgreement,
    #[serde(skip)]
    InvitationDiagnostics,
    #[serde(skip)]
    OpenProposal {
        txid: String,
    },
    #[serde(skip)]
    QueryProposals {
        query: ProposalQuery,
    },
    #[serde(skip)]
    ProjectScreen {
        selected_txid: Option<String>,
    },

    #[serde(skip)]
    StopPaymentWork {
        txid: String,
    },
    #[serde(skip)]
    DiscardPreparation {
        txid: String,
        incarnation: u64,
    },
}

pub(super) fn accepts(action: &Action) -> bool {
    matches!(action, Action::SoftwareCustodyWords)
}
