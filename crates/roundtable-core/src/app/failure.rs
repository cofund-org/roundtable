//! Closed operational failures. No text, causes, retry permission or invocation
//! state crosses this boundary. In particular, Canceled does not mean NotStarted.
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ExecutionStatus {
    Canceled,
    Deadline,
    Deferred,
    Limited,
    NeedsReconcile,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum OperationFailure {
    InvalidInput,
    Database,
    Protocol,
    UnsupportedProfile,
    Signing,
    Electrum,
    Execution {
        status: ExecutionStatus,
    },
    Internal,
    RecoveryCustodyMismatch,
    WrongRoundtableFile {
        found_table: bool,
    },
    Unexpected,
}
