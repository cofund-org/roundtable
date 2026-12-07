//! Public application command values, independent of FFI, storage and execution owners.
//!
//! Decoding these values never grants a review or invocation permit. Hosts retain the
//! original reviewed payment, durable reservation, owner and deadline separately.
//! Serde's representation is the existing native command-journal encoding. A future
//! worker uses bridge::envelope and its decimal 64-bit fields instead.
pub mod bridge;
pub mod diagnostic;
pub mod failure;
pub mod files;
pub mod invitation;
pub mod local;
pub mod network;
pub mod observations;
pub mod recovery;

use bitcoin::hashes::{sha256, Hash, HashEngine};
use serde::{Deserialize, Serialize};

/// Existing maximum serialized native command length, before request admission.
pub const MAX_COMMAND_BYTES: usize = 4096;
/// Existing maximum opaque ASCII operation identifier length. No normalization.
pub const MAX_OPERATION_ID_BYTES: usize = 128;

/// Validate the existing opaque caller identity without tightening its alphabet.
#[must_use]
pub fn valid_operation_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_OPERATION_ID_BYTES && id.is_ascii()
}

/// Bind the exact serialized command to the original Member's review commitment.
/// Neither a digest nor a caller-supplied commitment is an invocation capability.
/// The native host obtains that commitment while holding its original Member.
#[must_use]
pub fn request_digest(encoded: &[u8], review_commitment: Option<[u8; 32]>) -> Option<[u8; 32]> {
    if encoded.len() > MAX_COMMAND_BYTES {
        return None;
    }
    let mut engine = sha256::Hash::engine();
    engine.input(b"roundtable-command/v1/");
    engine.input(encoded);
    if let Some(commitment) = review_commitment {
        engine.input(&commitment);
    }
    Some(sha256::Hash::from_engine(engine).to_byte_array())
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Command {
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
pub enum CommandStatus {
    NotFound,
    Completed,
    NeedsReconcile,
    DeclineNotSaved,
    ApprovalNotSaved,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub enum CommandInvocation {
    NotStarted,
    #[default]
    MayHaveStarted,
    Completed,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandOutcome {
    pub operation_id: String,
    pub status: CommandStatus,
    pub txid: Option<String>,
    pub refresh_pending: bool,
    pub execution_generation: Option<u64>,
    pub invocation: CommandInvocation,
    pub signed: Option<bool>,
}

/// Closed diagnostic codes; no paths, keys, transaction bytes or remote text cross this seam.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum CommandFailureReason {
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
pub struct CommandFailure {
    pub reason: CommandFailureReason,
    pub stage: String,
}

#[cfg(test)]
mod tests;
