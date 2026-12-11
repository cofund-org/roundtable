//! Public invitation/notification facts. No review, journal, session or installation capability.
//! These values are shared by retained native jobs. They are not a bounded worker envelope.
use super::observations::{DeliveryProgress, Execution, WalletKind};
use serde::{Deserialize, Serialize};
/// The reference application's supported chains. This is an exact public label,
/// not Bitcoin's address-encoding network or an authenticated chain capability.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ReferenceNetwork {
    Regtest,
    Signet,
    Mutinynet,
    /// Shrincsnet's custom Signet, for Post-quantum tables only.
    Shrincsnet,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum InvitationDecision {
    Undecided,
    AcceptedPending,
    AcceptedInstalled,
    Rejected,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum InvitationStatus {
    NotStarted,
    Checking,
    Incomplete,
    Paused,
    Failed,
    NoRejectionObserved,
    Unavailable,
    Canceled,
    Closed,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvitationSnapshot {
    pub review_id: String,
    pub attachment_digest: String,
    pub table_fingerprint: String,
    pub table_name: String,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub founder_name: Option<String>,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub initial_member_name: Option<String>,
    pub network: ReferenceNetwork,
    pub seat_number: u32,
    pub threshold: u32,
    pub participant_count: u32,
    pub wallet_kind: WalletKind,
    pub formation_relay_urls: Vec<String>,
    pub wallet_relay_urls: Vec<String>,
    pub founder_public: String,
    pub local_decision: InvitationDecision,
    pub status: InvitationStatus,
    pub check: InvitationCheckMetadata,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub canceled_seat: Option<u32>,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub cancellation_id: Option<String>,
    pub durable: bool,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub delivery: Option<DeliveryProgress>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingAcceptance {
    pub decision_id: String,
    pub table_fingerprint: String,
    pub network: ReferenceNetwork,
    pub seat_number: u32,
    pub table_name: String,
    pub threshold: u32,
    pub participant_count: u32,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub initial_member_name: Option<String>,
    pub wallet_kind: WalletKind,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetirementReceipt {
    pub retirement_id: String,
    pub table_fingerprint: String,
    pub notification_retained: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvitationDiagnostics {
    pub context_fingerprint: String,
    pub table_name: String,
    pub threshold: u32,
    pub participant_count: u32,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub initial_member_name: Option<String>,
    pub local_decision: InvitationDecision,
    pub canceled: bool,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub rejecting_seat: Option<u32>,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub cancellation_id: Option<String>,
    pub certified: bool,
    pub member_present: bool,
    pub relay_count: u32,
    pub acknowledged_relay_count: u32,
    pub notification_pending: bool,
    #[serde(with = "super::bridge::optional_u64")]
    pub retry_at: Option<u64>,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub delivery: Option<DeliveryProgress>,
    pub service_eligible: bool,
    #[serde(with = "super::bridge::optional_u64")]
    pub service_deadline_unix: Option<u64>,
    pub relay_active: bool,
    #[serde(with = "super::bridge::optional_u64")]
    pub next_wake_unix: Option<u64>,
    pub retry_available: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotificationRecord {
    pub decision_id: String,
    pub table_fingerprint: String,
    pub table_name: String,
    pub threshold: u32,
    pub participant_count: u32,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub initial_member_name: Option<String>,
    pub network: ReferenceNetwork,
    pub local_decision: InvitationDecision,
    pub cancellation_id: String,
    pub canceled_seat: u32,
    pub relay_count: u32,
    pub acknowledged_mask: u8,
    pub acknowledged_relay_count: u32,
    pub pending: bool,
    pub runnable: bool,
    #[serde(with = "super::bridge::optional_u64")]
    pub retry_at: Option<u64>,
    #[serde(with = "super::bridge::decimal_u64")]
    pub generation: u64,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub event_id: Option<String>,
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub delivery: Option<DeliveryProgress>,
    pub service_eligible: bool,
    #[serde(with = "super::bridge::optional_u64")]
    pub service_deadline_unix: Option<u64>,
    pub relay_active: bool,
    #[serde(with = "super::bridge::optional_u64")]
    pub next_wake_unix: Option<u64>,
    pub retry_available: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotificationSnapshot {
    pub pending_count: u32,
    pub runnable: bool,
    #[serde(with = "super::bridge::optional_u64")]
    pub retry_at: Option<u64>,
    pub records: Vec<NotificationRecord>,
    /// Bounded public recovery delivery after a conflicted formation retires.
    /// This work has no refusal proof and does not represent cancellation.
    #[serde(deserialize_with = "super::bridge::required_option")]
    pub retained_recovery_execution: Option<Execution>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum InvitationCheckReason {
    None,
    Deadline,
    HistoryPending,
    NetworkUnavailable,
    ExecutionPaused,
    LocalLimited,
    ObservationFailed,
    ReopenRequired,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvitationCheckMetadata {
    #[serde(with = "super::bridge::optional_u64")]
    pub episode_id: Option<u64>,
    #[serde(with = "super::bridge::optional_u64")]
    pub requested_at_seconds: Option<u64>,
    /// Relative duration only; native and host monotonic origins are unrelated.
    #[serde(with = "super::bridge::decimal_u64")]
    pub remaining_millis: u64,
    #[serde(with = "super::bridge::optional_u64")]
    pub last_completed_at_seconds: Option<u64>,
    pub reason: InvitationCheckReason,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingAcceptanceDetails {
    pub pending: PendingAcceptance,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum InvitationOwnershipResult {
    Complete,
    Retired { receipt: RetirementReceipt },
}

#[cfg(test)]
mod tests;
