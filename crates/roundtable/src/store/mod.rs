//! Durable table facts, with mutation and raw SQL confined to the owner.

pub(crate) mod blob_format;
pub(crate) mod checkpoint_codec;
pub(crate) mod fixed_acts;
pub(crate) mod fixed_capacity;
pub(crate) mod fixed_payments;
pub(crate) mod fixed_proposals;
pub(crate) mod journal_checkpoint;
pub(crate) mod journal_state;
pub mod latch;
pub(crate) mod lifecycle_state;
pub mod log;
pub(crate) mod nonce_domain;
pub(crate) mod nonce_windows;
pub(crate) mod proposal_journal;
pub mod proposals;
pub(crate) mod resource_budget;
pub(crate) mod settlement;
pub mod shape;
pub(crate) mod signing_blobs;
pub(crate) mod signing_delivery;
pub(crate) mod tally_checkpoints;
pub(crate) mod tally_private;
pub(crate) mod tally_supply;
pub(crate) use orderings::frost_formation;

#[cfg(any(test, feature = "test-support"))]
pub mod lease;
#[cfg(not(any(test, feature = "test-support")))]
pub(crate) mod lease;
#[cfg(any(test, feature = "test-support"))]
pub mod open;
#[cfg(not(any(test, feature = "test-support")))]
pub(crate) mod open;
#[cfg(any(test, feature = "test-support"))]
pub mod orderings;
#[cfg(not(any(test, feature = "test-support")))]
pub(crate) mod orderings;
#[cfg(any(test, feature = "test-support"))]
pub mod sqlite;
#[cfg(not(any(test, feature = "test-support")))]
pub(crate) mod sqlite;

pub use open::OpenRefusal;
pub use orderings::LedgerError;
pub use orderings::ProposalDismissal;
pub use orderings::{BroadcastAttemptStatus, BroadcastResultKind};
pub use orderings::{CapacityCheck, RecordRefusal};
pub use orderings::{
    InventoryWrite, NoticeQueueWrite, ProjectionCompletion, ProjectionFlight, ProjectionTask,
    SessionWrite,
};
pub use orderings::{
    ProjectionObservation, ProjectionOutcome, ProjectionReadback, ProjectionReport,
};
pub use orderings::{
    TallyIntake, TallyIntakeAdvance, TallyIntakeContinuation, TallyIntakeFailure,
    TallyIntakeOutcome, TallyIntakePrepared, TallyIntakeStep,
};
pub use orderings::{TallyIntakeExecution, TallyIntakeReceipts, TallyStorageAdmission};
pub use sqlite::SqliteError;
