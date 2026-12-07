//! Exact value conversion at the generated native application boundary.
use super::*;

impl From<BrowserTableCommand> for AppCommand {
    fn from(value: BrowserTableCommand) -> Self {
        match value {
            BrowserTableCommand::PreparePayment {
                recipient,
                amount_sat,
                fee_rate_sat_per_vb,
                endpoint,
            } => Self::PreparePayment {
                recipient,
                amount_sat,
                fee_rate_sat_per_vb,
                endpoint,
            },
            BrowserTableCommand::PrepareReplacement {
                parent_txid,
                recipient,
                amount_sat,
                fee_rate_sat_per_vb,
                endpoint,
            } => Self::PrepareReplacement {
                parent_txid,
                recipient,
                amount_sat,
                fee_rate_sat_per_vb,
                endpoint,
            },
            BrowserTableCommand::Decline => Self::Decline,
            BrowserTableCommand::Resume {
                endpoint,
                acknowledgement,
            } => Self::Resume {
                endpoint,
                acknowledgement,
            },
            BrowserTableCommand::Approve {
                endpoint,
                acknowledgement,
            } => Self::Approve {
                endpoint,
                acknowledgement,
            },
            BrowserTableCommand::Republish { txid } => Self::Republish { txid },
        }
    }
}

impl From<AppCommand> for BrowserTableCommand {
    fn from(value: AppCommand) -> Self {
        match value {
            AppCommand::PreparePayment {
                recipient,
                amount_sat,
                fee_rate_sat_per_vb,
                endpoint,
            } => Self::PreparePayment {
                recipient,
                amount_sat,
                fee_rate_sat_per_vb,
                endpoint,
            },
            AppCommand::PrepareReplacement {
                parent_txid,
                recipient,
                amount_sat,
                fee_rate_sat_per_vb,
                endpoint,
            } => Self::PrepareReplacement {
                parent_txid,
                recipient,
                amount_sat,
                fee_rate_sat_per_vb,
                endpoint,
            },
            AppCommand::Decline => Self::Decline,
            AppCommand::Resume {
                endpoint,
                acknowledgement,
            } => Self::Resume {
                endpoint,
                acknowledgement,
            },
            AppCommand::Approve {
                endpoint,
                acknowledgement,
            } => Self::Approve {
                endpoint,
                acknowledgement,
            },
            AppCommand::Republish { txid } => Self::Republish { txid },
        }
    }
}

impl From<BrowserTableCommandStatus> for AppCommandStatus {
    fn from(value: BrowserTableCommandStatus) -> Self {
        match value {
            BrowserTableCommandStatus::NotFound => Self::NotFound,
            BrowserTableCommandStatus::Completed => Self::Completed,
            BrowserTableCommandStatus::NeedsReconcile => Self::NeedsReconcile,
            BrowserTableCommandStatus::DeclineNotSaved => Self::DeclineNotSaved,
            BrowserTableCommandStatus::ApprovalNotSaved => Self::ApprovalNotSaved,
        }
    }
}

impl From<AppCommandStatus> for BrowserTableCommandStatus {
    fn from(value: AppCommandStatus) -> Self {
        match value {
            AppCommandStatus::NotFound => Self::NotFound,
            AppCommandStatus::Completed => Self::Completed,
            AppCommandStatus::NeedsReconcile => Self::NeedsReconcile,
            AppCommandStatus::DeclineNotSaved => Self::DeclineNotSaved,
            AppCommandStatus::ApprovalNotSaved => Self::ApprovalNotSaved,
        }
    }
}

impl From<BrowserTableCommandInvocation> for AppCommandInvocation {
    fn from(value: BrowserTableCommandInvocation) -> Self {
        match value {
            BrowserTableCommandInvocation::NotStarted => Self::NotStarted,
            BrowserTableCommandInvocation::MayHaveStarted => Self::MayHaveStarted,
            BrowserTableCommandInvocation::Completed => Self::Completed,
        }
    }
}

impl From<AppCommandInvocation> for BrowserTableCommandInvocation {
    fn from(value: AppCommandInvocation) -> Self {
        match value {
            AppCommandInvocation::NotStarted => Self::NotStarted,
            AppCommandInvocation::MayHaveStarted => Self::MayHaveStarted,
            AppCommandInvocation::Completed => Self::Completed,
        }
    }
}

impl From<BrowserTableCommandFailureReason> for AppCommandFailureReason {
    fn from(value: BrowserTableCommandFailureReason) -> Self {
        match value {
            BrowserTableCommandFailureReason::Busy => Self::Busy,
            BrowserTableCommandFailureReason::EvidenceChanged => Self::EvidenceChanged,
            BrowserTableCommandFailureReason::BackendUnavailable => Self::BackendUnavailable,
            BrowserTableCommandFailureReason::TimedOut => Self::TimedOut,
            BrowserTableCommandFailureReason::Canceled => Self::Canceled,
            BrowserTableCommandFailureReason::RecipientEncoding => Self::RecipientEncoding,
            BrowserTableCommandFailureReason::RecipientNetwork => Self::RecipientNetwork,
            BrowserTableCommandFailureReason::SignetRecipientNetwork => {
                Self::SignetRecipientNetwork
            }
            BrowserTableCommandFailureReason::RecipientType => Self::RecipientType,
            BrowserTableCommandFailureReason::PaymentAmount => Self::PaymentAmount,
            BrowserTableCommandFailureReason::DustAmount => Self::DustAmount,
            BrowserTableCommandFailureReason::FeeRate => Self::FeeRate,
            BrowserTableCommandFailureReason::InvalidPayment => Self::InvalidPayment,
            BrowserTableCommandFailureReason::InsufficientFunds => Self::InsufficientFunds,
            BrowserTableCommandFailureReason::StorageUnavailable => Self::StorageUnavailable,
            BrowserTableCommandFailureReason::SigningDataChecking => Self::SigningDataChecking,
            BrowserTableCommandFailureReason::SigningDataInsufficient => {
                Self::SigningDataInsufficient
            }
            BrowserTableCommandFailureReason::SigningEvidenceUnavailable => {
                Self::SigningEvidenceUnavailable
            }
            BrowserTableCommandFailureReason::ChainUnavailable => Self::ChainUnavailable,
            BrowserTableCommandFailureReason::CapacityUnavailable => Self::CapacityUnavailable,
            BrowserTableCommandFailureReason::SigningRecoveryRequired => {
                Self::SigningRecoveryRequired
            }
            BrowserTableCommandFailureReason::SigningPolicyChanging => Self::SigningPolicyChanging,
            BrowserTableCommandFailureReason::SigningRouteBlocked => Self::SigningRouteBlocked,
            BrowserTableCommandFailureReason::Unknown => Self::Unknown,
        }
    }
}

impl From<AppCommandFailureReason> for BrowserTableCommandFailureReason {
    fn from(value: AppCommandFailureReason) -> Self {
        match value {
            AppCommandFailureReason::Busy => Self::Busy,
            AppCommandFailureReason::EvidenceChanged => Self::EvidenceChanged,
            AppCommandFailureReason::BackendUnavailable => Self::BackendUnavailable,
            AppCommandFailureReason::TimedOut => Self::TimedOut,
            AppCommandFailureReason::Canceled => Self::Canceled,
            AppCommandFailureReason::RecipientEncoding => Self::RecipientEncoding,
            AppCommandFailureReason::RecipientNetwork => Self::RecipientNetwork,
            AppCommandFailureReason::SignetRecipientNetwork => Self::SignetRecipientNetwork,
            AppCommandFailureReason::RecipientType => Self::RecipientType,
            AppCommandFailureReason::PaymentAmount => Self::PaymentAmount,
            AppCommandFailureReason::DustAmount => Self::DustAmount,
            AppCommandFailureReason::FeeRate => Self::FeeRate,
            AppCommandFailureReason::InvalidPayment => Self::InvalidPayment,
            AppCommandFailureReason::InsufficientFunds => Self::InsufficientFunds,
            AppCommandFailureReason::StorageUnavailable => Self::StorageUnavailable,
            AppCommandFailureReason::SigningDataChecking => Self::SigningDataChecking,
            AppCommandFailureReason::SigningDataInsufficient => Self::SigningDataInsufficient,
            AppCommandFailureReason::SigningEvidenceUnavailable => Self::SigningEvidenceUnavailable,
            AppCommandFailureReason::ChainUnavailable => Self::ChainUnavailable,
            AppCommandFailureReason::CapacityUnavailable => Self::CapacityUnavailable,
            AppCommandFailureReason::SigningRecoveryRequired => Self::SigningRecoveryRequired,
            AppCommandFailureReason::SigningPolicyChanging => Self::SigningPolicyChanging,
            AppCommandFailureReason::SigningRouteBlocked => Self::SigningRouteBlocked,
            AppCommandFailureReason::Unknown => Self::Unknown,
        }
    }
}

impl From<BrowserTableCommandOutcome> for AppCommandOutcome {
    fn from(value: BrowserTableCommandOutcome) -> Self {
        Self {
            operation_id: value.operation_id,
            status: value.status.into(),
            txid: value.txid,
            refresh_pending: value.refresh_pending,
            execution_generation: value.execution_generation,
            invocation: value.invocation.into(),
            signed: value.signed,
        }
    }
}

impl From<AppCommandOutcome> for BrowserTableCommandOutcome {
    fn from(value: AppCommandOutcome) -> Self {
        Self {
            operation_id: value.operation_id,
            status: value.status.into(),
            txid: value.txid,
            refresh_pending: value.refresh_pending,
            execution_generation: value.execution_generation,
            invocation: value.invocation.into(),
            signed: value.signed,
        }
    }
}

impl From<BrowserTableCommandFailure> for AppCommandFailure {
    fn from(value: BrowserTableCommandFailure) -> Self {
        Self {
            reason: value.reason.into(),
            stage: value.stage,
        }
    }
}

impl From<AppCommandFailure> for BrowserTableCommandFailure {
    fn from(value: AppCommandFailure) -> Self {
        Self {
            reason: value.reason.into(),
            stage: value.stage,
        }
    }
}
