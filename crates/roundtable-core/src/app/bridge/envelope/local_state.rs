//! Only the existing public state-result actions cross this boundary. Native
//! validation still owns candidate/transaction semantics; budgets are caller ceilings.
use crate::app::{
    bridge::decimal_u64,
    local::{Action, ProposalQuery},
};
use serde::{Deserialize, Serialize};
#[cfg(test)]
mod tests;
#[derive(Serialize, Deserialize)]
#[serde(remote = "Action", deny_unknown_fields)]
pub(super) enum StateAction {
    ApproveFormation {
        candidate_id: String,
    },
    RejectFormation,
    RetryFormation,
    ResumeDelivery,
    Republish {
        txid: String,
    },
    CheckSavedSignatures {
        txid: String,
    },
    Hide {
        txid: String,
    },
    Restore {
        txid: String,
    },
    AcknowledgeClosures {
        #[serde(with = "decimal_u64")]
        high_water: u64,
    },
    Snapshot,
    RefreshExecution,
    #[serde(skip)]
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

    StopPaymentWork {
        txid: String,
    },
    DiscardPreparation {
        txid: String,
        #[serde(with = "decimal_u64")]
        incarnation: u64,
    },
}
