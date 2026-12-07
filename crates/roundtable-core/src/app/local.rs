//! Retained local request values shared by native and browser hosts.
//!
//! A request chooses an operation; it contains no execution, review, file,
//! custody or device capability. The host retains the original owner, validated
//! arguments, timestamp, deadline and any invoked completion duty. Native input
//! validation and result delivery remain at their existing admission boundaries.
//! No new serialization or browser endpoint is defined here.
use super::observations::{PageDirection, ProposalDetail, ProposalPage, ProposalWindow};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProposalQuery {
    Page {
        cursor: Option<String>,
        limit: u32,
    },
    Window {
        anchor: Option<String>,
        direction: PageDirection,
        limit: u32,
    },
    DismissedWindow {
        anchor: Option<String>,
        direction: PageDirection,
        limit: u32,
    },
    Detail {
        txid: String,
    },
    Overlaps {
        txid: String,
        cursor: Option<String>,
        limit: u32,
    },
}

/// Public query facts only. No live review, signer or invocation permit.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[expect(
    clippy::large_enum_variant,
    reason = "Preserve the shared native query value layout; the outer response already boxes these facts."
)]
pub enum ProposalQueryResult {
    Page { page: ProposalPage },
    Window { window: ProposalWindow },
    Detail { detail: ProposalDetail },
}
impl ProposalQuery {
    pub fn matches(&self, result: &ProposalQueryResult) -> bool {
        matches!(
            (self, result),
            (
                Self::Page { .. } | Self::Overlaps { .. },
                ProposalQueryResult::Page { .. }
            ) | (
                Self::Window { .. } | Self::DismissedWindow { .. },
                ProposalQueryResult::Window { .. }
            )
        ) || matches!((self, result), (Self::Detail { txid }, ProposalQueryResult::Detail { detail }) if *txid == detail.motion.txid)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Action {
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
        high_water: u64,
    },
    /// Detached local observation; never admits signing or transport.
    Snapshot,
    /// Finish local receipts and expire saved work without renewing it.
    RefreshExecution,
    SoftwareCustodyWords,
    PublicDescriptors,
    PublicAgreement,
    InvitationDiagnostics,
    OpenProposal {
        txid: String,
    },
    QueryProposals {
        query: ProposalQuery,
    },
    ProjectScreen {
        selected_txid: Option<String>,
    },

    /// End local work after its original delivery window, preserving consent.
    StopPaymentWork {
        txid: String,
    },
    /// Discard only this exact unpublished, unsigned private preparation.
    DiscardPreparation {
        txid: String,
        incarnation: u64,
    },
}

impl Action {
    /// Whether a pending protocol write can return retained proposal advice.
    pub fn proposal_advice(&self) -> bool {
        matches!(
            self,
            Self::Snapshot
                | Self::OpenProposal { .. }
                | Self::QueryProposals { .. }
                | Self::ProjectScreen { .. }
        )
    }

    /// Choose the existing wallet-lifetime owner instead of foreground execution.
    /// This classification is not a live owner or permission to invoke an action.
    pub fn passive(&self) -> bool {
        matches!(
            self,
            Self::Snapshot
                | Self::RefreshExecution
                | Self::SoftwareCustodyWords
                | Self::PublicDescriptors
                | Self::PublicAgreement
                | Self::InvitationDiagnostics
                | Self::OpenProposal { .. }
                | Self::QueryProposals { .. }
                | Self::ProjectScreen { .. }
        )
    }
}

#[cfg(test)]
mod tests;

/// Detached results from local state operations. They grant no replay permission.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[expect(
    clippy::large_enum_variant,
    reason = "Preserve the shared native state value layout and its existing FFI adapters."
)]
pub enum StateResult {
    Snapshot {
        snapshot: super::observations::Snapshot,
    },
    Repair {
        status: super::observations::TallyRepairStatus,
    },
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StateResultKind {
    Snapshot,
    Repair,
}
impl StateResult {
    pub fn kind(&self) -> StateResultKind {
        match self {
            Self::Snapshot { .. } => StateResultKind::Snapshot,
            Self::Repair { .. } => StateResultKind::Repair,
        }
    }
}
impl Action {
    /// Closed public state-result family. Private/opaque/device requests use their own boundaries.
    pub fn state_result_kind(&self) -> Option<StateResultKind> {
        match self {
            Self::CheckSavedSignatures { .. } => Some(StateResultKind::Repair),
            Self::ApproveFormation { .. }
            | Self::RejectFormation
            | Self::RetryFormation
            | Self::ResumeDelivery
            | Self::Republish { .. }
            | Self::Hide { .. }
            | Self::Restore { .. }
            | Self::AcknowledgeClosures { .. }
            | Self::Snapshot
            | Self::RefreshExecution
            | Self::StopPaymentWork { .. }
            | Self::DiscardPreparation { .. } => Some(StateResultKind::Snapshot),
            _ => None,
        }
    }
    pub fn state_matches(&self, result: &StateResult) -> bool {
        self.state_result_kind() == Some(result.kind())
    }
}
