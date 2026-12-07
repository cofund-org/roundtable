//! Durable identities for invoked software commands. A prepared record is
//! deliberately ambiguous after a crash: it never authorizes whole-command replay.
use super::*;
use roundtable::elapsed::Deadline as NativeDeadline;
use serde::{Deserialize, Serialize};

mod bridge;
mod values;
pub use bridge::BrowserTableCommandJob;
mod admission;
mod execution;
pub(super) mod recovery;
mod storage;
pub use recovery::{BrowserTableQuery, BrowserTableQueryJob, BrowserTableQueryResult};

// One actual native attempt, distinct from pending controller polls.
fn command_attempt_entry() -> Result<(), BrowserError> {
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum BrowserTableCommand {
    PreparePayment {
        recipient: String,
        amount_sat: u64,
        fee_rate_sat_per_vb: u64,
        endpoint: String,
    },
    PrepareReplacement {
        parent_txid: String,
        recipient: String,
        amount_sat: u64,
        fee_rate_sat_per_vb: u64,
        endpoint: String,
    },
    Decline,
    Resume {
        endpoint: String,
        acknowledgement: Option<String>,
    },
    Approve {
        endpoint: String,
        acknowledgement: Option<String>,
    },
    Republish {
        txid: String,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum BrowserTableCommandStatus {
    NotFound,
    Completed,
    NeedsReconcile,
    DeclineNotSaved,
    ApprovalNotSaved,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub enum BrowserTableCommandInvocation {
    NotStarted,
    #[default]
    MayHaveStarted,
    Completed,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserTableCommandOutcome {
    pub operation_id: String,
    pub status: BrowserTableCommandStatus,
    pub txid: Option<String>,
    pub refresh_pending: bool,
    pub execution_generation: Option<u64>,
    pub invocation: BrowserTableCommandInvocation,
    pub signed: Option<bool>,
}

/// Closed diagnostic codes; no paths, keys, transaction bytes or remote text cross this seam.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum BrowserTableCommandFailureReason {
    Busy,
    EvidenceChanged,
    BackendUnavailable,
    TimedOut,
    Canceled,
    InvalidPayment,
    InsufficientFunds,
    StorageUnavailable,
    SigningDataChecking,
    SigningDataInsufficient,
    SigningEvidenceUnavailable,
    ChainUnavailable,
    CapacityUnavailable,
    SigningRecoveryRequired,
    SigningPolicyChanging,
    SigningRouteBlocked,
    Unknown,
    RecipientEncoding,
    RecipientNetwork,
    SignetRecipientNetwork,
    RecipientType,
    PaymentAmount,
    DustAmount,
    FeeRate,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BrowserTableCommandFailure {
    pub reason: BrowserTableCommandFailureReason,
    pub stage: String,
}

fn command_failure(error: &BrowserError) -> AppCommandFailure {
    use AppCommandFailureReason as Reason;
    let fields = bitcoin_failure_fields(error);
    let code = fields["reason"].as_str();
    let reason = match error {
        BrowserError::Execution {
            status: crate::wallet::BrowserExecutionStatus::Deferred,
            ..
        } => Reason::Busy,
        BrowserError::Execution {
            status: crate::wallet::BrowserExecutionStatus::Canceled,
            ..
        } => Reason::Canceled,
        BrowserError::Execution {
            status: crate::wallet::BrowserExecutionStatus::Deadline,
            ..
        } => Reason::TimedOut,
        BrowserError::Execution {
            status: crate::wallet::BrowserExecutionStatus::NeedsReconcile,
            details,
        } if details == "Bitcoin evidence was invalidated before command invocation" => {
            Reason::EvidenceChanged
        }
        BrowserError::Protocol { .. } if fields["stage"] == "approve" => match code {
            Some("signing_data_changed") => Reason::EvidenceChanged,
            Some("signing_data_checking") => Reason::SigningDataChecking,
            Some("signing_data_insufficient") => Reason::SigningDataInsufficient,
            Some("signing_data_evidence_unavailable") => Reason::SigningEvidenceUnavailable,
            Some("signing_data_chain_unavailable" | "stale_chain") => Reason::ChainUnavailable,
            Some("signing_data_storage_unavailable") => Reason::StorageUnavailable,
            Some("signing_data_capacity_unavailable") => Reason::CapacityUnavailable,
            Some("signing_data_recovery_required") => Reason::SigningRecoveryRequired,
            Some("signing_data_policy_changing") => Reason::SigningPolicyChanging,
            Some("signing_route_blocked") => Reason::SigningRouteBlocked,
            _ => Reason::Unknown,
        },
        BrowserError::Database { .. } if code == Some("wallet_revision_changed") => {
            Reason::EvidenceChanged
        }
        BrowserError::Database { .. } => Reason::StorageUnavailable,
        BrowserError::Electrum { .. } => Reason::BackendUnavailable,
        BrowserError::InvalidInput { .. } if code == Some("coin_selection") => {
            Reason::InsufficientFunds
        }
        BrowserError::InvalidInput { .. } => match code {
            Some("recipient_encoding") => Reason::RecipientEncoding,
            Some("recipient_network") => Reason::RecipientNetwork,
            Some("signet_recipient_network") => Reason::SignetRecipientNetwork,
            Some("recipient_type") => Reason::RecipientType,
            Some("payment_amount") => Reason::PaymentAmount,
            Some("dust_amount") => Reason::DustAmount,
            Some("fee_rate") => Reason::FeeRate,
            _ => Reason::InvalidPayment,
        },
        _ => Reason::Unknown,
    };
    AppCommandFailure {
        reason,
        stage: fields["stage"].as_str().unwrap_or("command").to_owned(),
    }
}
fn retry_preparation(outcome: &AppCommandOutcome, failure: &AppCommandFailure) -> bool {
    outcome.invocation == AppCommandInvocation::NotStarted
        && matches!(
            failure.reason,
            AppCommandFailureReason::Busy | AppCommandFailureReason::EvidenceChanged
        )
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedCommand {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    invocation_opening: Option<[u8; 32]>,
    #[serde(default)]
    failure: Option<AppCommandFailure>,
    preparation: bool,
    command: Option<AppCommand>,
    review_commitment: Option<[u8; 32]>,
    schema: u8,
    request: [u8; 32],
    outcome: AppCommandOutcome,
}

/// Bounded owned identity, not an invocation permit. It can survive a storage
/// yield without borrowing the FFI command or granting replay authority.
#[derive(Clone, Copy)]
pub(super) struct RecordedCommand {
    operation_id: [u8; 128],
    operation_len: u8,
    request: [u8; 32],
    deadline: Option<NativeDeadline>,
}
impl RecordedCommand {
    pub(super) fn new(
        id: &str,
        request: [u8; 32],
        deadline: Option<NativeDeadline>,
    ) -> Result<Self, BrowserError> {
        valid_id(id)?;
        let mut operation_id = [0; 128];
        operation_id[..id.len()].copy_from_slice(id.as_bytes());
        Ok(Self {
            operation_id,
            operation_len: id.len() as u8,
            request,
            deadline,
        })
    }
    pub(super) fn id(&self) -> &str {
        std::str::from_utf8(&self.operation_id[..usize::from(self.operation_len)])
            .expect("validated ASCII operation identity")
    }
    pub(super) fn deadline(self) -> Option<NativeDeadline> {
        self.deadline
    }
    pub(super) fn association(self) -> ([u8; 32], [u8; 32]) {
        (
            sha256::Hash::hash(self.id().as_bytes()).to_byte_array(),
            self.request,
        )
    }
    pub(super) fn mark_invoked(
        self,
        holder: &mut command_store::Opening,
        token: &crate::wallet::network_runtime::ExecutionToken,
    ) -> Result<(), BrowserError> {
        let store = holder.ready()?;
        let name = format!("o-{}", store.id(self.id().as_bytes()));
        let original = store.read(&name)?;
        let mut saved = decode_saved(&original, self.id())?;
        if saved.request != self.request
            || saved.outcome.status != AppCommandStatus::NeedsReconcile
            || saved.outcome.invocation != AppCommandInvocation::NotStarted
        {
            return Err(invalid("command cannot begin again"));
        }
        saved.invocation_opening = Some(holder.incarnation);
        saved.outcome.invocation = AppCommandInvocation::MayHaveStarted;
        holder.write_marker(
            token,
            self.association().0,
            self.deadline,
            command_store::Change {
                name,
                expected: Some(roundtable::runtime::identity::command_record_digest(
                    &original,
                )),
                payload: Zeroizing::new(serde_json::to_vec(&saved).map_err(core_error)?),
            },
        )
    }
}

fn valid_id(id: &str) -> Result<(), BrowserError> {
    if !app::valid_operation_id(id) {
        return Err(invalid("command operation identifier is invalid"));
    }
    Ok(())
}

fn decode_saved(bytes: &[u8], id: &str) -> Result<SavedCommand, BrowserError> {
    let saved: SavedCommand = serde_json::from_slice(bytes).map_err(core_error)?;
    if saved.schema != 2
        || saved.outcome.operation_id != id
        || saved.outcome.status == AppCommandStatus::NotFound
    {
        return Err(invalid("command outcome identity differs"));
    }
    Ok(saved)
}

impl BrowserTableSession {
    // This marker precedes the actual member/wallet mutation, after read-only
    // preflight. The captured permit owns the remaining private completion.
    // The store must already be reserved: never initialize it by reacquiring a
    // session lock while this boundary holds wallet/session state.
    fn mark_recorded_command_invoked(
        &self,
        command: RecordedCommand,
        token: &crate::wallet::network_runtime::ExecutionToken,
    ) -> Result<(), BrowserError> {
        let mut holder = self
            .command_outcomes
            .try_lock()
            .map_err(|error| match error {
                std::sync::TryLockError::WouldBlock => BrowserError::Execution {
                    status: crate::wallet::BrowserExecutionStatus::Deferred,
                    details: "command outcome storage is in use".into(),
                },
                std::sync::TryLockError::Poisoned(_) => {
                    BrowserError::internal("command outcome storage is unavailable")
                }
            })?;
        command.mark_invoked(&mut holder, token)
    }

    pub(super) fn begin_recorded_command(
        &self,
        token: &crate::wallet::network_runtime::ExecutionToken,
        command: Option<RecordedCommand>,
    ) -> Result<crate::wallet::network_runtime::ExecutionPermit, BrowserError> {
        let permit = token.begin()?;
        if let Some(command) = command {
            self.mark_recorded_command_invoked(command, token)?;
        }
        Ok(permit)
    }

    fn execute_command_inner(
        &self,
        operation_id: String,
        command: AppCommand,
        review: Option<Arc<BrowserTableReview>>,
        current_time_seconds: u64,
    ) -> Result<AppCommandOutcome, BrowserError> {
        execution::Job::new(self, operation_id, command, review)?.wait(self, current_time_seconds)
    }
}

impl BrowserTableSession {
    /// Read the reason for the final attempt. Old receipts have no classification.
    pub fn command_failure(
        &self,
        operation_id: String,
    ) -> Result<Option<BrowserTableCommandFailure>, BrowserError> {
        valid_id(&operation_id)?;
        self.failure_recovery
            .try_lock()
            .map_err(command_store::lock_error)?
            .failure(self, operation_id)
            .map(|value| value.map(Into::into))
    }

    /// Restore only the exact draft associated with this preparation intent.
    /// Older unassociated drafts require explicit selection through reviewMotion.
    pub fn preparation_review(
        &self,
        operation_id: String,
    ) -> Result<Option<Arc<BrowserTableReview>>, BrowserError> {
        valid_id(&operation_id)?;
        self.preparation_recovery
            .try_lock()
            .map_err(command_store::lock_error)?
            .review(self, operation_id)
    }
}

fn record_command_result(
    log: &developer_log::DeveloperLogContext,
    started: Instant,
    result: &Result<AppCommandOutcome, BrowserError>,
) {
    match result {
        Err(error) => record_bitcoin_failure(log, "command.execute", None, started, error),
        Ok(outcome) => bitcoin_event(
            log,
            "command.execute",
            "completed",
            outcome.txid.as_deref(),
            "Command outcome recorded",
            || serde_json::json!({"status": outcome.status, "invocation": outcome.invocation, "refresh_pending": outcome.refresh_pending}),
        ),
    }
}
