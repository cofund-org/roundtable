//! Detached screen and review facts. These values never reconstruct a review.
use super::*;
use crate::app::bridge::Signed64;
use crate::app::observations::{self, Payment, ProposalDetail, Snapshot};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Screen {
    Deferred,
    Pending {
        snapshot: Box<Snapshot>,
        #[serde(deserialize_with = "required_option")]
        diagnostics: Option<InvitationDiagnostics>,
    },
    Ready {
        projection: Box<Projection>,
        #[serde(deserialize_with = "required_option")]
        diagnostics: Option<InvitationDiagnostics>,
    },
}
impl Screen {
    pub(super) fn validate(&self) -> Result<(), Error> {
        match self {
            Self::Pending { snapshot, .. } if !snapshot.storage_pending => Err(Error::Identity),
            Self::Ready { projection, .. } if projection.snapshot.storage_pending => {
                Err(Error::Identity)
            }
            _ => Ok(()),
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewFacts {
    pub reference: Label,
    #[serde(with = "crate::app::bridge::payment")]
    pub payment: Payment,
    #[serde(deserialize_with = "required_option")]
    pub detail: Option<ProposalDetail>,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub enum InvitationDecision {
    Undecided,
    Accepted,
    Rejected,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvitationDiagnostics {
    pub context_fingerprint: String,
    pub local_decision: InvitationDecision,
    pub canceled: bool,
    #[serde(deserialize_with = "required_option")]
    pub rejecting_seat: Option<i32>,
    pub certified: bool,
    pub member_present: bool,
    pub relay_count: i32,
    pub acknowledged_relay_count: i32,
    pub notification_pending: bool,
    #[serde(deserialize_with = "required_option")]
    pub retry_at: Option<Signed64>,
    #[serde(deserialize_with = "required_option")]
    pub cancellation_id: Option<String>,
    #[serde(deserialize_with = "required_option")]
    pub delivery: Option<Delivery>,
    pub execution: Execution,
    pub table_name: String,
    #[serde(deserialize_with = "required_option")]
    pub threshold: Option<i32>,
    #[serde(deserialize_with = "required_option")]
    pub participant_count: Option<i32>,
    #[serde(deserialize_with = "required_option")]
    pub initial_member_name: Option<String>,
}
/// Already-projected host display values, including one-based receipt seats.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Delivery {
    pub phase: observations::DeliveryPhase,
    pub received: i32,
    pub total: i32,
    pub local_receipts: Vec<Receipt>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub seat_number: i32,
    pub status: observations::LocalReceiptStatus,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Execution {
    pub relay_active: bool,
    pub service_eligible: bool,
    #[serde(deserialize_with = "required_option")]
    pub service_deadline_unix: Option<Signed64>,
    #[serde(deserialize_with = "required_option")]
    pub next_wake_unix: Option<Signed64>,
    pub retry_available: bool,
}
