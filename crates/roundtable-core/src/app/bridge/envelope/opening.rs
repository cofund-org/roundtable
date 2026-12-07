//! Public opening facts; the original live review stays exclusively in the host.
use crate::app::local::{Action, ProposalQuery};
use serde::{Deserialize, Serialize};
#[cfg(test)]
mod tests;
#[derive(Serialize, Deserialize)]
#[serde(remote = "Action", deny_unknown_fields)]
pub(super) enum OpeningAction {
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
    #[serde(skip)]
    SoftwareCustodyWords,
    #[serde(skip)]
    PublicDescriptors,
    #[serde(skip)]
    PublicAgreement,
    #[serde(skip)]
    InvitationDiagnostics,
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

use super::{required_option, Error, Label, ReviewFacts};
use crate::app::observations::ProposalDetail;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpeningFacts {
    pub txid: Label,
    pub settled: bool,
    #[serde(deserialize_with = "required_option")]
    pub detail: Option<ProposalDetail>,
    #[serde(deserialize_with = "required_option")]
    pub review: Option<ReviewFacts>,
    pub needs_wallet_refresh: bool,
}
impl OpeningFacts {
    pub(super) fn validate(&self) -> Result<(), Error> {
        if self.settled {
            return if self.detail.is_none() && self.review.is_none() && !self.needs_wallet_refresh {
                Ok(())
            } else {
                Err(Error::Identity)
            };
        }
        let detail = self.detail.as_ref().ok_or(Error::Identity)?;
        if detail.motion.txid != self.txid.as_str() {
            return Err(Error::Identity);
        }
        if let Some(review) = &self.review {
            if self.needs_wallet_refresh
                || review.payment.txid != self.txid.as_str()
                || review
                    .detail
                    .as_ref()
                    .is_none_or(|d| d.motion.txid != self.txid.as_str())
            {
                return Err(Error::Identity);
            }
        }
        Ok(())
    }
    pub(super) fn matches(&self, action: &Action) -> bool {
        matches!(action, Action::OpenProposal { txid } if txid == self.txid.as_str())
    }
}
