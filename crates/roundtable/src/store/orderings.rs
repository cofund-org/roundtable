//! The five application durability orderings.
//!
//! The counter measures protected journal appends and application SQL commits.
//! Basic F1/F2 costs three such barriers, plus one when it must first reserve
//! completion space. Immutable-object and checkpoint file synchronization is
//! accounted separately; this counter is not a total of all filesystem I/O.
//!
//! # The five
//!
//! - **F0**, before the coordination key signs any draft commitment, freeze
//!   included: the three witness rows, `table_root` and `table_created`, in one
//!   transaction. Widened from "before an approval" because the freeze is also
//!   a signature over a draft and it is the founder's *first* one.
//! - **F1**, before the signer runs: reserve completion space when needed, then
//!   append the signing intent. Both are protected journal facts; no database
//!   projection may claim an intent before its journal append is durable.
//! - **F2** appends the signed state to the protected journal, then commits the
//!   verified transaction, its delivery obligation and the journal watermark.
//! - **F3**, per inbound batch: the merged motion, the seen-set and the cursor
//!   in one transaction. The cursor moves only with the merge, or it can outrun
//!   the events it stands for.
//! - **F4**, before a broadcast: the attempt is recorded first, so an
//!   unanswered broadcast reads as "possibly sent" rather than "not sent".
//!
//! # Why the order within F1 and F2 matters
//!
//! The log is written before the database, always. The database's record of the
//! log's length is a low-water mark, so a log ahead of it replays and a log
//! behind it refuses. Writing the database first inverts that: a crash in
//! between leaves the database claiming entries the log has not got, and the
//! wallet never opens again.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::XOnlyPublicKey;
use bitcoin::{OutPoint, Txid};
#[cfg(any(test, feature = "test-support"))]
use rusqlite::Connection;
use rusqlite::OptionalExtension as _;

use crate::crypto::stream::Plane;
#[path = "member_names.rs"]
pub(crate) mod member_names;
#[path = "negotiation.rs"]
pub(crate) mod negotiation;
#[path = "transaction.rs"]
mod transaction;
#[path = "dismissal.rs"]
mod dismissal;
#[path = "fixed_act_store.rs"]
mod fixed_act_store;
#[path = "fixed_approval_recovery.rs"]
mod fixed_approval_recovery;
pub(crate) use fixed_approval_recovery::Flight as ApprovalRecovery;
#[path = "fixed_approval_write.rs"]
mod fixed_approval_write;
pub(crate) use fixed_approval_write::FixedApprovalFlight;
#[path = "approval_preparation.rs"]
mod approval_preparation;
#[path = "fixed_act_preparation.rs"]
mod fixed_act_preparation;
pub(crate) use approval_preparation::{
    ApprovalPreparation, ConsentGuard, ConsentReceipt, Phase as ApprovalPhase, PreparedApproval,
    RepairingApproval,
};
#[path = "proposer_preparation.rs"]
mod proposer_preparation;
pub(crate) use proposer_preparation::{ProposerOutcome, ProposerPreparation};
#[path = "proposer_output.rs"]
mod proposer_output;
pub(crate) use proposer_output::{
    Flight as ProposerOutputFlight, PublicOutput as ProposerPublicOutput,
};
#[path = "proposer_publication.rs"]
mod proposer_publication;
pub(crate) use proposer_publication::{
    Flight as ProposerPublicationFlight, PublicPublication as ProposerPublicPublication,
};

#[path = "fixed_capacity_store.rs"]
mod fixed_capacity_store;
#[path = "fixed_delivery_cache.rs"]
pub(crate) mod fixed_delivery_cache;
#[path = "fixed_inbox.rs"]
pub(crate) mod fixed_inbox;
#[path = "fixed_inputs.rs"]
mod fixed_inputs;
#[path = "fixed_offer_delivery.rs"]
pub(crate) mod fixed_offer_delivery;
#[path = "fixed_payment_store.rs"]
mod fixed_payment_store;
#[path = "fixed_proposal_store.rs"]
mod fixed_proposal_store;
#[path = "journal_append.rs"]
mod journal_append;
pub(crate) use journal_append::{Append as JournalAppend, Receipt as JournalReceipt};
#[path = "journal_maintenance.rs"]
mod journal_maintenance;
#[path = "journal_worker.rs"]
pub(crate) mod journal_worker;
#[path = "nonce_domain_store.rs"]
mod nonce_domain_store;
pub(crate) use nonce_domain_store::{DomainFlight, DomainPreparation, DomainWrite};
#[path = "nonce_allocation.rs"]
mod nonce_allocation;
#[path = "nonce_domain_read.rs"]
pub(crate) mod nonce_domain_read;
#[path = "nonce_window_store.rs"]
mod nonce_window_store;
pub(crate) use nonce_allocation::Allocation as NonceAllocation;
#[path = "nonce_claims.rs"]
mod nonce_claims;
pub(crate) use nonce_claims::{ClaimSpec, NonceClaims};
#[path = "nonce_evidence.rs"]
mod nonce_evidence;
pub(crate) use nonce_evidence::{BurnReceipt as NonceBurnReceipt, Evidence as NonceEvidence};
#[path = "tally_maintenance_store.rs"]
mod tally_maintenance_store;
pub(crate) use tally_maintenance_store::SupplyMaintenance;
#[path = "operating_policy.rs"]
mod operating_policy;
#[path = "proposal_delivery.rs"]
mod proposal_delivery;
#[path = "proposal_store.rs"]
mod proposal_store;
#[cfg(test)]
#[path = "proposal_store_tests.rs"]
mod proposal_store_tests;
#[path = "protocol_read.rs"]
mod protocol_read;
pub(crate) use protocol_read::Read as ProtocolRead;
#[path = "recovery.rs"]
pub(crate) mod recovery;
#[path = "republication.rs"]
mod republication;
#[path = "resource_usage.rs"]
pub(crate) mod resource_usage;
#[path = "settlement_store.rs"]
mod settlement_store;
#[path = "signing_cleanup.rs"]
mod signing_cleanup;
#[path = "signing_delivery_store.rs"]
mod signing_delivery_store;
#[path = "signing_store.rs"]
pub(crate) mod signing_store;
pub(crate) use signing_cleanup::SigningCleanup;
#[path = "tally_checkpoint_store.rs"]
mod tally_checkpoint_store;
pub(crate) use tally_checkpoint_store::{CheckpointFlight, CheckpointWrite};
#[path = "tally_delivery_store.rs"]
pub(crate) mod tally_delivery_store;
#[path = "tally_inventory_store.rs"]
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "Peer inventory awaits the application transport/controller integration"
    )
)]
pub(crate) mod tally_inventory_store;
#[path = "tally_member_store.rs"]
mod tally_member_store;
#[path = "tally_notice_store.rs"]
pub(crate) mod tally_notice_store;
pub(crate) use tally_notice_store::NoticeAcceptanceFlight;
pub use tally_notice_store::NoticeQueueWrite;
#[path = "tally_private_append.rs"]
mod tally_private_append;
#[path = "tally_private_store.rs"]
mod tally_private_store;
pub(crate) use tally_private_append::TallyPrivateAppend;
pub(crate) use tally_private_store::{TallyEntered, TallySaved};
#[path = "tally_projection_store.rs"]
mod tally_projection_store;
#[path = "tally_session_evidence.rs"]
pub(crate) mod tally_session_evidence;
pub use tally_projection_store::{
    ProjectionObservation, ProjectionOutcome, ProjectionReadback, ProjectionReport,
};
#[path = "projection_task.rs"]
mod projection_task;
pub use projection_task::{ProjectionCompletion, ProjectionFlight, ProjectionTask};
pub use tally_inventory_store::InventoryWrite;
pub use tally_session_evidence::SessionWrite;
#[path = "proposer_queue.rs"]
pub(crate) mod proposer_queue;
#[path = "proposer_queue_job.rs"]
pub(crate) mod proposer_queue_job;
#[path = "tally_intake_execution.rs"]
mod tally_intake_execution;
pub use tally_intake_execution::{
    TallyIntakeExecution, TallyIntakeReceipts, TallyStorageAdmission,
};
#[path = "tally_intake.rs"]
mod tally_intake;
pub use tally_intake::{
    TallyIntake, TallyIntakeAdvance, TallyIntakeContinuation, TallyIntakeFailure,
    TallyIntakeOutcome, TallyIntakePrepared, TallyIntakeStep,
};
#[path = "tally_supply_store.rs"]
mod tally_supply_store;
pub(crate) use tally_supply_store::{SupplyFlight, SupplyWrite};
#[path = "wal.rs"]
mod wal;
pub use dismissal::ProposalDismissal;
#[path = "admission.rs"]
pub(crate) mod admission;
#[path = "admission_maintenance.rs"]
mod admission_maintenance;
#[path = "broadcast_state.rs"]
pub(crate) mod broadcast_state;
#[path = "local_delivery_consumption.rs"]
pub(crate) mod local_delivery_consumption;
#[path = "local_sql_reservations.rs"]
mod local_sql_reservations;
#[path = "proposal_comments.rs"]
pub(crate) mod proposal_comments;
pub use broadcast_state::{BroadcastAttemptStatus, BroadcastResultKind};
pub(crate) use proposal_comments::ProposalComment;
pub(crate) use republication::{MaintenanceBatch, NewGeneration};

use super::latch::{LatchRecord, LatchState, LatchView};
use super::log::{self, LogError};
use super::open::{self, OpenRefusal, OpenedStore};
use super::sqlite;
use crate::motion::header::{Adopted, FirstSeenFrom, Header};
use crate::socket::outbox::{PublicationState, PublicationUpdate, Rejection};
use crate::socket::seams::Entropy;
use crate::table::cut::Cut;
use crate::table::seams::StoreLayout;

/// Why an ordering could not complete.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LedgerError {
    /// An ordering wrote to a motion that is not there.
    ///
    /// Raised rather than swallowed. `execute` hands back how many rows it
    /// changed and every statement here threw that away, so a merge into a
    /// motion nobody had created returned the same `Ok(())` as one that landed.
    NoSuchMotion,
    /// The durability settings are no longer what they must be.
    Undurable,
    /// A coin is already committed to a different transaction.
    LatchRefused,
    /// An immutable formation context was replaced by different bytes.
    ContextMismatch,
    /// The protected operation cannot fit without exceeding the log read bound.
    Capacity,
    /// An owned journal effect or receipt must finish before another store turn.
    /// This is a wait condition, never evidence that the effect did not run.
    Pending,
    /// Persistence may have changed; discard this owner and reopen before proceeding.
    ReopenRequired,
    /// The log would not accept the entry.
    Log(LogError),
    /// A write failed.
    Io,
    /// A stale local incarnation or mutable action generation was supplied.
    StaleProposal,
    /// Durable lifecycle rules prohibit this local action.
    ProposalClosed,
    /// Retained signing/publication evidence makes this decision ineligible.
    ProposalIneligible,
}

impl From<rusqlite::Error> for LedgerError {
    fn from(_: rusqlite::Error) -> Self {
        Self::Io
    }
}

/// How many times this ledger has made something durable.
///
/// Counts protected journal appends and application SQL commits, including
/// resource-reservation records. Object-file and checkpoint synchronization
/// have separate durability boundaries and are not included in this counter.
#[derive(Debug, Default)]
pub struct Barriers(AtomicU64, AtomicUsize);

impl Barriers {
    fn charge(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }

    /// How many barriers have been spent.
    #[must_use]
    pub fn count(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }

    /// Hold the count still for a signing cleanup. The cleanup runs in steps
    /// across turns and its protection read must stay current between them;
    /// a commit or journal append in between is fatal to it by design. While
    /// any hold is alive the ledger refuses to start another ordering
    /// (`Pending`), so a writer waits for the cleanup instead of ending it.
    pub(crate) fn hold(self: &Arc<Self>) -> BarrierHold {
        self.1.fetch_add(1, Ordering::AcqRel);
        BarrierHold(self.clone())
    }

    fn held(&self) -> bool {
        self.1.load(Ordering::Acquire) != 0
    }
}

/// A signing cleanup's hold on the barrier count, released when dropped.
pub(crate) struct BarrierHold(Arc<Barriers>);

impl Drop for BarrierHold {
    fn drop(&mut self) {
        self.0 .1.fetch_sub(1, Ordering::AcqRel);
    }
}

/// One wrap owed to relays, as F2 commits it.
///
/// A struct rather than a tuple because the last three fields are all numbers
/// and identifiers, and a caller that transposed two of them would produce a
/// row that stores fine and republishes wrong.
#[derive(Clone, Copy, Debug)]
pub struct OutboxRow<'a> {
    /// The identifier a relay will acknowledge.
    pub event_id: &'a [u8; 32],
    /// The exact wrap bytes, never re-encoded.
    pub event_json: &'a [u8],
    /// When it was minted.
    pub created_at: u64,
    /// Which size class it padded to.
    pub size_class: u32,
    /// A hash of the ORDERED relay list.
    ///
    /// The acknowledgement mask's bits are positional over that list, so a
    /// reordered list makes a stored bit name a different relay.
    pub relay_list_hash: &'a [u8; 32],
}

/// Maximum outer event IDs retained as a delivery optimization.
pub const MAX_SEEN_WRAPS: usize = 4_096;
/// Invalid envelopes never become permanent database rows.
pub const MAX_REJECTED_WRAPS: usize = 1_024;
/// New unapproved peer proposals retained per authenticated original member.
/// Existing motions and durable signing obligations are never evicted at this bound.
pub const MAX_PENDING_MOTIONS_PER_MEMBER: usize = 32;

/// An authentic original member seal retained independently of relay retries.
#[derive(Clone, Eq, PartialEq)]
pub struct RetainedArtifact {
    /// Verified inner event identity, unchanged by an outer republication.
    pub logical_id: [u8; 32],
    /// Original member seal signer, independently of the forwarding publisher.
    pub author: XOnlyPublicKey,
    /// Exact original encrypted, signed seal bytes.
    pub seal_json: Vec<u8>,
    /// The transaction whose evidence this seal carries.
    pub txid: Txid,
}

impl core::fmt::Debug for RetainedArtifact {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("RetainedArtifact")
            .field(
                "logical_id",
                &crate::socket::event::lower_hex(&self.logical_id),
            )
            .field("author", &self.author)
            .field("seal_bytes", &self.seal_json.len())
            .field("txid", &self.txid)
            .finish()
    }
}

impl RetainedArtifact {
    /// Capture an opened spend. Formation has its own durable proof records.
    #[must_use]
    pub fn from_opened(opened: &crate::envelope::open::Opened) -> Option<Self> {
        let unsigned_txid = opened.payload.proposal_txid()?;
        Some(Self {
            logical_id: opened.logical_id,
            author: opened.author,
            seal_json: opened.seal_json.clone(),
            txid: unsigned_txid,
        })
    }
}

/// Facts that become durable together at the inbound ordering. The transport
/// must only acknowledge page coverage after this batch commits.
#[derive(Default)]
pub(crate) struct CommitBatch<'a> {
    /// New or promoted authenticated motion headers.
    pub sighted: &'a [Sighting<'a>],
    /// Verified canonical PSBTs after this intake batch.
    pub merged: &'a [(Txid, &'a [u8])],
    /// Fully processed outer event identities.
    pub seen: &'a [[u8; 32]],
    /// Archival cursor proven by this same batch.
    pub cursor: Option<(&'a str, u64)>,
    /// Real relay ACK masks to merge monotonically.
    pub acknowledged: &'a [([u8; 32], u8)],
    /// Exact envelopes acknowledged by every target.
    pub published: &'a [[u8; 32]],
    /// Bounded per-target retry/refusal state.
    pub updates: &'a [PublicationUpdate],
    /// New useful original signed seals to retain.
    pub artifacts: &'a [RetainedArtifact],
    /// Read progress validated against the same application outcomes.
    pub recovery: &'a [crate::socket::recovery_state::RecoveryCheckpoint],
    /// Verified lifecycle evidence and wallet history projections.
    pub controls: &'a [crate::store::proposals::ProposalControlUpdate],
    pub indices: &'a [crate::store::proposals::MotionIndexUpdate],
    /// Original participants responsible for introducing each new proposal.
    pub introducers: std::collections::BTreeMap<Txid, u8>,
    /// Admission receipts and bounded storage charges committed with their inputs.
    pub tickets: &'a [admission::TicketId],
    pub peer_sql_charges: &'a [resource_usage::PeerSqlCharge],
}

/// One wrap still owed to relays, as F2 stored it.
///
/// The bytes are returned exactly as they were minted. Re-encoding them would
/// produce a different identifier, and a relay that already acknowledged the
/// first would be asked to accept a second wrap saying the same thing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OwedWrap {
    /// The identifier a relay acknowledges.
    pub event_id: [u8; 32],
    /// The exact wrap bytes.
    pub event_json: Vec<u8>,
    /// When it was minted.
    pub created_at: u64,
    /// Which size class it padded to.
    pub size_class: u32,
    /// A hash of the ordered relay list the mask's bits are positional over.
    pub relay_list_hash: [u8; 32],
    /// Which relays have acknowledged it, positionally over that list.
    pub relay_ok_mask: u64,
    /// The motion this wrap carries, if it is a spend.
    ///
    /// `None` is a formation wrap. The two planes share one outbox but may have
    /// distinct relay lists; this tells a restart which courier a row
    /// belongs to: a formation wrap republished through the table's
    /// authenticated lane would link the two identities at the relay.
    pub txid: Option<Txid>,
    /// Durable distinction between original obligations and replaceable copies.
    pub purpose: crate::socket::outbox::PublicationPurpose,
}

/// One motion as an inbound batch first has it.
///
/// `psbt` must be *admitted* bytes — what `hold` or `merge_signatures`
/// produced, never a peer's bytes as they arrived. A row created from
/// unadmitted bytes is a peer's description of a coin, stored as though this
/// wallet had checked it.
///
/// There is no provenance field: F3 is the wire, so a row it creates is a
/// peer's by construction.
#[derive(Clone, Copy, Debug)]
pub struct Sighting<'a> {
    /// The independently verified PSBT has threshold signatures on every input.
    pub signing_complete: bool,
    /// What this arrival says the spend is for. The pump creates a row only
    /// from a header its proposer's stamp authenticates.
    pub header: &'a Header,
    /// The artifact to store, if this sighting is what creates the row.
    pub psbt: &'a [u8],
}

/// One motion as this device holds it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredMotion {
    /// Member whose authenticated seal first introduced this motion.
    pub intake_member: u8,
    /// Threshold completion proved by local PSBT verification, never a relay claim.
    pub signing_complete: bool,
    /// What this device shows for the spend, as fixed at first sight.
    pub header: Header,
    /// Where this device first saw it.
    pub first_seen_from: FirstSeenFrom,
    /// The artifact: the baseline, and every cell proved against it.
    pub psbt: Vec<u8>,
    /// How many arrivals tried to change the header. Should be zero.
    pub altered: u64,
    /// When this device signed, if it has.
    pub signed_by_me_at: Option<u64>,
    /// When a broadcast was last armed, if one was.
    pub broadcast_attempted_at: Option<u64>,
}

/// How long a session record that does not fit is offered again before it is given up and
/// its member's history marked incomplete. Long enough for a moment of low space or a busy
/// budget to pass; short enough that a record which will never fit does not hold the reading
/// position for long. Measured from the first refusal, not counted in offers: the pump may
/// offer a held record many times a minute.
pub const RECORD_HOLD: std::time::Duration = std::time::Duration::from_secs(5 * 60);
/// Records held at once. Past this a new refusal is given up at once, as before.
pub(super) const RECORD_HOLDS: usize = 64;

/// Which limit refused new work. A closed list: it names a check, never an amount or a path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CapacityCheck {
    /// More session records than one member may have kept.
    SessionRecords,
    /// The table's database and its write-ahead file together are at their ceiling.
    StoreSize,
    /// The device, or the browser's allowance for the site, has too little free space.
    FreeSpace,
    /// The store's own budget for this kind of data, in total or for one member, is used up.
    Budget,
}

/// A member's session record that was refused for lack of room.
///
/// A diagnostic only. It grants nothing and decides nothing: the refusal and its consequence
/// were already settled by the store when this was noted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecordRefusal {
    /// The check that refused it.
    pub check: CapacityCheck,
    /// The seat whose record it was.
    pub owner: u8,
    /// Whether that seat's history is marked incomplete as a result. Its signing data is then
    /// not used again by this member.
    pub history_incomplete: bool,
}

/// A table's durable state and its transactional write orderings.
pub struct Ledger {
    store: OpenedStore,
    // The capacity check that last refused, for the diagnostic below. Reset by its reader.
    capacity_check: Cell<Option<CapacityCheck>>,
    record_refusal: Cell<Option<RecordRefusal>>,
    // Session records there was no room for that are being offered again: record id to
    // (seat, its sequence, when first refused). In memory only: the reading position stays behind a held
    // record, so after a restart it is read again and this starts afresh.
    record_holds: RefCell<std::collections::BTreeMap<[u8; 32], (u8, u64, crate::clock::Instant)>>,
    record_held: Cell<bool>,
    record_hold: Cell<std::time::Duration>,
    // Whether the caller will offer a refused record again. Only the pump reading new
    // history does; a record replayed by a repair read was read before and is not offered
    // by the cursor again, so it is given up at once.
    record_hold_allowed: Cell<bool>,
    layout: StoreLayout,
    log_path: PathBuf,
    signing_path: PathBuf,
    barriers: Arc<Barriers>,
    poisoned: Cell<bool>,
    // A known pending append cannot clear an independent fatal retirement.
    journal_pending: bool,
    // Only the exact move-only append/receipt owns the strong reference. Loss
    // or write failure turns a temporary wait into explicit reopen refusal.
    journal_pending_owner: std::sync::Weak<()>,
    log_capacity: usize,
    journal_index: RefCell<Option<super::proposal_journal::JournalIndex>>,
    manifest_decode_cache: admission::ManifestDecodeCache,
    manifest_file_cache: RefCell<super::signing_blobs::ManifestFileCache>,
    dependency_file_cache: RefCell<super::signing_blobs::DependencyFileCache>,
    rejected: RefCell<VecDeque<[u8; 32]>>,
    musig2_chain: RefCell<std::collections::BTreeMap<Txid, crate::elapsed::Observation>>,
    /// Unit tests cannot wait out a real check lifetime. They mark a standing
    /// check as about to lapse here; a newly recorded check clears the mark.
    #[cfg(test)]
    musig2_chain_lapsing: RefCell<std::collections::BTreeSet<Txid>>,
    inventory_decode_cache: tally_inventory_store::DecodeCache,
    session_head_decode_cache: tally_session_evidence::DecodeCache,
    own_height_cache: RefCell<super::tally_supply::CreationHeightCache>,
    session_height_cache: tally_session_evidence::CreationHeights,
    session_reference_cache: tally_session_evidence::ManifestHeaders,
    // Every txid ever authorized at F1, rebuilt at open from the complete
    // protected log and kept in step by append_journal_payload.
    approved_headers: BTreeSet<Txid>,
    refresh_publisher: [u8; 32],
    refresh_now: u64,
    wal_path: PathBuf,
    wal_checked_changes: Option<u64>,
    journal_checked_sequence: Option<u64>,
    admission_maintenance_cursor: Option<[u8; 32]>,
    local_sql_maintenance_cursor: Option<[u8; 32]>,
    fixed_public_recovery: BTreeSet<Txid>,
    /// Files of payments settled in this process, captured before their
    /// settlement record removed the references (S17). Not durable: open's
    /// sweep of unnamed files covers a restart.
    settlement_files: std::collections::BTreeMap<[u8; 32], super::settlement::Files>,
    /// Test-only evidence ceilings. Production is always
    /// [`signing_blobs::Limits::PRODUCTION`]; a test lowers them to reach a
    /// refusal that 256 MiB and 8192 files could otherwise only be reached by
    /// writing 256 MiB.
    #[cfg(test)]
    pub(crate) signing_limits: super::signing_blobs::Limits,
}

impl Ledger {
    /// Where this table's files live.
    pub(crate) fn layout(&self) -> &StoreLayout {
        &self.layout
    }

    /// Open a table's ledger.
    ///
    /// # Errors
    ///
    /// Any [`OpenRefusal`]. A refusal here is final: the store is not in a
    /// state this device may write to.
    pub fn open(layout: &StoreLayout, entropy: &mut impl Entropy) -> Result<Self, OpenRefusal> {
        let store = open::open(layout, entropy)?;
        // Verify the protected semantic state before upgrading an existing
        // database. Physical parsing alone cannot validate a saved checkpoint.
        let index = match store.checkpoint_meta {
            Some(meta) => {
                super::proposal_journal::JournalIndex::read_checkpoint(layout, &store.install, meta)
            }
            None => {
                super::proposal_journal::JournalIndex::read(&store.active_log_path, &store.install)
            }
        }
        .map_err(|_| OpenRefusal::LogCorrupt)?;
        let active_log_path = store.active_log_path.clone();
        let mut wal_path = crate::os::fs::canonicalize(&layout.database)
            .map_err(|_| OpenRefusal::Io)?
            .into_os_string();
        wal_path.push("-wal");
        let mut ledger = Self {
            store,
            layout: layout.clone(),
            log_path: active_log_path,
            signing_path: layout.signing.clone(),
            barriers: Arc::new(Barriers::default()),
            capacity_check: Cell::new(None),
            record_refusal: Cell::new(None),
            record_holds: RefCell::new(std::collections::BTreeMap::new()),
            record_held: Cell::new(false),
            record_hold: Cell::new(RECORD_HOLD),
            record_hold_allowed: Cell::new(true),
            poisoned: Cell::new(false),
            journal_pending: false,
            journal_pending_owner: std::sync::Weak::new(),
            log_capacity: log::MAX_LOG_BYTES,
            journal_index: RefCell::new(None),
            manifest_decode_cache: Default::default(),
            manifest_file_cache: Default::default(),
            dependency_file_cache: Default::default(),
            rejected: RefCell::new(VecDeque::new()),
            musig2_chain: RefCell::new(Default::default()),
            #[cfg(test)]
            musig2_chain_lapsing: RefCell::new(Default::default()),
            inventory_decode_cache: Default::default(),
            session_head_decode_cache: Default::default(),
            own_height_cache: Default::default(),
            session_height_cache: Default::default(),
            session_reference_cache: Default::default(),
            approved_headers: BTreeSet::new(),
            refresh_publisher: [0; 32],
            refresh_now: 0,
            wal_path: PathBuf::from(wal_path),
            wal_checked_changes: None,
            journal_checked_sequence: None,
            admission_maintenance_cursor: None,
            local_sql_maintenance_cursor: None,
            fixed_public_recovery: BTreeSet::new(),
            settlement_files: Default::default(),
            #[cfg(test)]
            signing_limits: super::signing_blobs::Limits::PRODUCTION,
        };
        ledger.store.connection.execute_batch("CREATE TEMP TABLE journal_authorizations(txid BLOB PRIMARY KEY NOT NULL) WITHOUT ROWID; CREATE TEMP TABLE journal_musig2(txid BLOB PRIMARY KEY NOT NULL,approved INTEGER NOT NULL,fenced INTEGER NOT NULL,attention INTEGER NOT NULL) WITHOUT ROWID").map_err(|_|OpenRefusal::LogCorrupt)?;
        ledger
            .init_proposal_collection()
            .map_err(|_| OpenRefusal::LogCorrupt)?;
        // The same lease still owns the log. Populate the connection-local projections
        // from the verified index; subsequent reads still check its file stamp.
        ledger
            .install_journal_index(index)
            .map_err(|_| OpenRefusal::LogCorrupt)?;
        ledger.approved_headers = ledger
            .with_journal_index(|index| Ok(index.authorizations.keys().copied().collect()))
            .map_err(|_| OpenRefusal::LogCorrupt)?;
        ledger
            .validate_signing_blobs()
            .map_err(|_| OpenRefusal::LogCorrupt)?;
        ledger
            .replay_operating_policy()
            .map_err(|_| OpenRefusal::LogCorrupt)?;
        ledger
            .replay_proposal_journal()
            .map_err(|_| OpenRefusal::LogCorrupt)?;
        ledger
            .finish_checkpoint_open()
            .map_err(|_| OpenRefusal::LogCorrupt)?;
        ledger
            .finish_checkpoint_cleanup()
            .map_err(|_| OpenRefusal::LogCorrupt)?;
        ledger
            .sweep_settled_sql()
            .map_err(|_| OpenRefusal::LogCorrupt)?;
        ledger
            .reconcile_admissions()
            .map_err(|_| OpenRefusal::LogCorrupt)?;
        ledger
            .recover_own_offer_cache()
            .map_err(|_| OpenRefusal::LogCorrupt)?;
        ledger
            .cleanup_unprepared_signing()
            .map_err(|_| OpenRefusal::LogCorrupt)?;
        match ledger.finish_settlements_at_open(8) {
            Ok(()) | Err(LedgerError::Capacity) => {}
            Err(_) => return Err(OpenRefusal::LogCorrupt),
        }
        ledger.fixed_public_recovery = ledger
            .with_journal_index(|i| {
                Ok(i.fixed_acts
                    .payments
                    .payments
                    .values()
                    .filter(|p| p.completion.is_some())
                    .map(|p| Txid::from_byte_array(p.txid))
                    .chain(
                        i.admission
                            .entries
                            .values()
                            .filter(|e| {
                                e.prepared.fixed_completion
                                    && e.phase == admission::Phase::Applied
                                    && !e.cleaned
                            })
                            .map(|e| Txid::from_byte_array(e.prepared.txid)),
                    )
                    .collect())
            })
            .map_err(|_| OpenRefusal::LogCorrupt)?;
        Ok(ledger)
    }

    /// The barrier counter, for a gate to assert against.
    #[must_use]
    pub fn barriers(&self) -> Arc<Barriers> {
        Arc::clone(&self.barriers)
    }

    /// Whether the last open had to repair a torn final entry.
    #[must_use]
    pub fn repaired_torn_tail_on_open(&self) -> bool {
        self.store.repaired_torn_tail
    }

    /// Entries the log held beyond the database's record, from the last crash.
    #[must_use]
    pub fn replayed(&self) -> &[log::Entry] {
        &self.store.replayed
    }

    /// Live input authorizations from the protected journal at this opening.
    pub fn latch(&self) -> Result<LatchView, LedgerError> {
        self.with_journal_index(|index| {
            Ok(LatchView::from_sources(
                index.authorizations.values().flat_map(|history| {
                    let held = super::latch::Held {
                        txid: history.current.txid,
                        state: history.highest,
                    };
                    history
                        .current
                        .outpoints
                        .iter()
                        .map(move |outpoint| (*outpoint, held))
                }),
            ))
        })
    }

    /// Retain the authenticated, public formation context before any JOIN.
    /// Exact replay is harmless; replacing the identity is refused.
    ///
    /// # Errors
    /// If the context differs from the existing one or cannot be committed.
    pub fn f0_context(&mut self, bytes: &[u8], name: &str) -> Result<(), LedgerError> {
        self.check_durable()?;
        if let Some((existing, existing_name)) = self.formation_context()? {
            return if existing == bytes && existing_name == name {
                Ok(())
            } else {
                Err(LedgerError::ContextMismatch)
            };
        }
        self.transaction(|transaction| {
            transaction
                .execute(
                    "INSERT INTO formation_context (id, context, name) VALUES (1, ?1, ?2)",
                    rusqlite::params![bytes, name],
                )?;
            Ok(())
        })
    }

    /// The public formation context recorded before this member joined.
    ///
    /// # Errors
    /// If the store cannot be read.
    pub fn formation_context(&self) -> Result<Option<(Vec<u8>, String)>, LedgerError> {
        self.store
            .connection
            .query_row(
                "SELECT context, name FROM formation_context WHERE id = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|_| LedgerError::Io)
    }
    /// The operating roster and wallet identity authenticated at setup.
    pub(crate) fn operating_context(
        &self,
    ) -> Result<Option<crate::table::invitation::Context>, LedgerError> {
        self.formation_context()?
            .map(|(bytes, _)| {
                crate::table::invitation::Context::from_bytes(&bytes)
                    .map_err(|_| LedgerError::ContextMismatch)
            })
            .transpose()
    }

    #[cfg(test)]
    pub(crate) fn test_wallet_context(&mut self, wallet: [u8; 32], threshold: u8, members: u8) {
        use crate::table::invitation::{table_name_hash, Context};
        let name = "Test table";
        let key = bitcoin::secp256k1::SecretKey::from_slice(&[3; 32]).unwrap();
        let context = Context {
            wallet_id: wallet,
            session_id: [1; 32],
            network: crate::Network::Regtest,
            members: u16::from(members),
            threshold: u16::from(threshold),
            table_created: 1,
            stream_commitment: [2; 32],
            founder: key
                .x_only_public_key(&bitcoin::secp256k1::Secp256k1::new())
                .0,
            formation_relay_list_hash: [4; 32],
            wallet_relay_list_hash: [5; 32],
            name_hash: table_name_hash(name),
        };
        context.validate().unwrap();
        self.f0_context(&context.to_bytes(), name).unwrap();
    }

    #[cfg(test)]
    /// F1: reserve completion space if needed, then record the signing intent.
    /// An exact already-retained intent performs neither append again.
    ///
    /// # Errors
    ///
    /// [`LedgerError::LatchRefused`] if the same transaction changes its original
    /// input set. Independently reviewed competing transaction IDs are allowed.
    pub fn f1_latch_signing(&mut self, record: &LatchRecord) -> Result<(), LedgerError> {
        let mut exact = record.fixture_authorization();
        if let Some(state) = self.proposal_lifecycle(&record.txid)? {
            exact.incarnation = state.incarnation;
            exact.terms_id = state.origin.map(|term| term.terms_id);
        }
        self.f1_authorize_exact(&exact)
    }

    #[cfg(test)]
    /// F2: commit the signature, the outbox row, and the log's new high water.
    ///
    /// # Errors
    ///
    /// If the transaction cannot be committed.
    pub fn f2_commit_signed(
        &mut self,
        record: &LatchRecord,
        sighting: Option<&Header>,
        psbt: &[u8],
        signed_at: u64,
        outbox: Option<OutboxRow<'_>>,
    ) -> Result<(), LedgerError> {
        self.f2_commit_signed_with_artifact(record, sighting, psbt, signed_at, outbox, None)
    }

    #[cfg(test)]
    /// F2 also retains the authentic original seal in the signature transaction.
    #[allow(clippy::too_many_arguments)]
    pub fn f2_commit_signed_with_artifact(
        &mut self,
        record: &LatchRecord,
        sighting: Option<&Header>,
        psbt: &[u8],
        signed_at: u64,
        outbox: Option<OutboxRow<'_>>,
        artifact: Option<&RetainedArtifact>,
    ) -> Result<(), LedgerError> {
        self.f2_commit_signed_with_index(
            record, sighting, psbt, signed_at, outbox, artifact, None, false,
        )
    }

    /// Commit verified signature/index facts, retained seal, and delivery at F2.
    #[allow(clippy::too_many_arguments)]
    pub fn f2_commit_signed_with_index(
        &mut self,
        record: &LatchRecord,
        sighting: Option<&Header>,
        psbt: &[u8],
        signed_at: u64,
        outbox: Option<OutboxRow<'_>>,
        artifact: Option<&RetainedArtifact>,
        index: Option<&crate::store::proposals::MotionIndexUpdate>,
        origin_carried: bool,
    ) -> Result<(), LedgerError> {
        let before = self.log_length()?;
        let result = self.f2_commit_proposal_inner(
            record,
            sighting,
            psbt,
            signed_at,
            outbox,
            artifact,
            index,
            origin_carried,
        );
        if result.is_err() && self.log_length().is_ok_and(|after| after > before) {
            self.require_reopen();
            return Err(LedgerError::ReopenRequired);
        }
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn f2_commit_proposal_inner(
        &mut self,
        record: &LatchRecord,
        sighting: Option<&Header>,
        psbt: &[u8],
        signed_at: u64,
        outbox: Option<OutboxRow<'_>>,
        artifact: Option<&RetainedArtifact>,
        index: Option<&crate::store::proposals::MotionIndexUpdate>,
        origin_carried: bool,
    ) -> Result<(), LedgerError> {
        if index.is_some_and(|index| index.txid != record.txid) {
            return Err(LedgerError::ContextMismatch);
        }
        if artifact.is_some_and(|artifact| artifact.txid != record.txid) {
            return Err(LedgerError::ContextMismatch);
        }
        Cut::AfterSigningBeforeCommit.reached();
        self.check_durable()?;
        // Before the append, not after. F2 writes the log first by design, and
        // a refusal discovered after it would leave a `signed` entry the
        // database has no motion for -- replayable, but with the signature
        // bytes gone.
        let authorized = self.with_journal_index(|index| {
            if index.settlement.is_settled(&record.txid.to_byte_array()) {
                return Err(LedgerError::ProposalClosed);
            }
            Ok(index
                .authorization(&record.txid)
                .filter(|prior| same_coins(&prior.outpoints, &record.outpoints))
                .cloned())
        })?;
        if sighting.is_none() && !self.holds_motion(&record.txid)? {
            return Err(LedgerError::NoSuchMotion);
        }
        let mut authorized = authorized.ok_or(LedgerError::LatchRefused)?;
        let lifecycle_records = if index.is_some_and(|index| index.quorum_complete)
            && self
                .proposal_lifecycle(&record.txid)?
                .is_none_or(|state| !state.quorum_complete)
        {
            vec![crate::store::proposals::LifecycleJournal::Quorum {
                txid: record.txid.to_byte_array(),
            }]
        } else {
            vec![]
        };
        let publication_enabled = outbox.is_some()
            && self
                .proposal_lifecycle(&record.txid)?
                .is_none_or(|state| state.permits_publication(false));
        let delivery_plan = outbox
            .filter(|_| publication_enabled)
            .map(|row| {
                self.preflight_delivery_sql(
                    &record.txid,
                    *row.event_id,
                    (row.event_json.len()
                        + artifact.map_or(0, |a| a.seal_json.len())
                        + psbt.len()
                        + 8192) as u64,
                    None,
                )
            })
            .transpose()?;
        self.append_lifecycle_records(&lifecycle_records)?;
        if authorized.state != LatchState::Signed {
            authorized.state = LatchState::Signed;
            let signed = super::proposal_journal::Record::Authorization(authorized);
            self.append_journal_payload(&signed.encode().ok_or(LedgerError::Capacity)?)?;
        }

        let sequence = self.log_length()?;
        self.transaction(|transaction| {

        if let Some(header) = sighting {
            // The verdict is not returned. A locally composed proposal that
            // collides with a peer's earlier header for the same transaction is
            // recorded in `altered` and read back by `altered_headers`, which
            // is where an alarm belongs; F2's caller has nothing to do about it
            // in the moment. The sighting stores the same bytes F2 is about to
            // commit, so the row is never created holding bytes F2 did not.
            let _ = Self::sight(transaction, header, psbt, FirstSeenFrom::Mine)?;
        }
        let changed = transaction
            .execute(
                "UPDATE motions SET psbt = ?2, signed_by_me_at = COALESCE(signed_by_me_at,?3) WHERE txid = ?1",
                rusqlite::params![
                    record.txid.to_raw_hash().to_byte_array().as_slice(),
                    psbt,
                    i64::try_from(signed_at).unwrap_or(i64::MAX)
                ],
            )?;
        if changed != 1 {
            // Dropping the transaction on this return rolls it back, so
            // nothing is half-applied.
            return Err(LedgerError::NoSuchMotion);
        }

        if let Some(row) = outbox.filter(|_|publication_enabled) {
            transaction
                .execute(
                    "INSERT INTO outbox (event_id, txid, event_json, relay_list_hash, size_class, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT(event_id) DO NOTHING",
                    rusqlite::params![
                        row.event_id.as_slice(),
                        record.txid.to_raw_hash().to_byte_array().as_slice(),
                        row.event_json,
                        row.relay_list_hash.as_slice(),
                        row.size_class,
                        i64::try_from(row.created_at).unwrap_or(i64::MAX)
                    ],
                )?;
        }

        if let Some(row)=outbox {
            transaction.execute("INSERT OR IGNORE INTO proposal_publications(event_id,txid,is_control) SELECT ?1,?2,0 WHERE EXISTS(SELECT 1 FROM outbox WHERE event_id=?1)",rusqlite::params![row.event_id.as_slice(),record.txid.to_byte_array().as_slice()])?;
        }
        self.apply_proposal_controls(transaction,&[],&lifecycle_records,&[])?;
        if publication_enabled {
            if let Some(plan)=&delivery_plan {local_delivery_consumption::apply_delivery_consumption(transaction,plan)?;}
        }
        if let Some(index)=index {proposal_store::apply_index(transaction,index)?;}
        transaction.execute("UPDATE proposal_state SET own_cells=1,locally_live=1 WHERE txid=?1",rusqlite::params![record.txid.to_byte_array().as_slice()])?;
        if let Some(artifact) = artifact {
            self.retain_artifact(transaction, artifact, signed_at)?;
            if let Some(row) = outbox.filter(|_|publication_enabled) {
                transaction.execute("INSERT OR IGNORE INTO musig2_delivery(event,logical) VALUES(?1,?2)",
                    rusqlite::params![row.event_id.as_slice(),artifact.logical_id.as_slice()])?;
            }
            let memo:String=transaction.query_row("SELECT memo FROM motions WHERE txid=?1",[record.txid.to_byte_array().as_slice()],|r|r.get(0))?;
            self.retain_proposal_comment(transaction,&record.txid,artifact.author,artifact.logical_id,&memo)?;
            if origin_carried {transaction.execute("UPDATE proposal_state SET control_generation=MAX(control_generation,1) WHERE txid=?1 AND origin IS NOT NULL AND NOT EXISTS(SELECT 1 FROM proposal_declines d WHERE d.txid=proposal_state.txid)",[record.txid.to_byte_array().as_slice()])?;}
        }

            self.mark_software_sql_applied(transaction,&record.txid)?;
        self.record_log_length(transaction, sequence)?;
        Ok(())
        })?;
        Cut::AfterCommitBeforePublish.reached();
        Ok(())
    }

    /// Persist an inbound batch. Its receive progress advances with the admitted facts.
    ///
    /// `merged` carries what each motion looks like after this batch was folded
    /// into it. The cursor discipline is only worth having if the merge it
    /// moves with is written down: a cursor past an event whose signatures were
    /// never stored is a cursor past a signature nobody will send again.
    ///
    /// The outbox rides the same batch. `acknowledged` carries each row some
    /// relay answered this turn with the mask as it now stands, ORed into the
    /// stored row so a restart republishes only to the relays that have not
    /// answered; `published` names the rows every relay has taken, which are
    /// deleted. A wrap is owed until every relay has it, and the promise that
    /// a republish keeps its identifier is only kept if what was published is
    /// written down here.
    ///
    /// All of it in one transaction and one barrier. A second commit here
    /// would silently double the per-batch cost the whole ordering exists to
    /// bound.
    ///
    /// # Errors
    ///
    /// If the transaction cannot be committed.
    pub(crate) fn commit_inbound(
        &mut self,
        batch: CommitBatch<'_>,
    ) -> Result<Vec<Adopted>, LedgerError> {
        let tickets = batch.tickets;
        let before = self.log_length()?;
        let receipt_inputs = if tickets.is_empty() {
            Vec::new()
        } else {
            self.admission_receipt_inputs(tickets)?
        };
        let result = self.commit_inbound_proposal_inner(batch, &receipt_inputs);
        if result.is_err() && self.log_length().is_ok_and(|after| after > before) {
            self.require_reopen();
            return Err(LedgerError::ReopenRequired);
        }
        let adopted = result?;
        if let Err(error) = self.finish_admissions(tickets) {
            self.require_reopen();
            return Err(error);
        }
        Ok(adopted)
    }

    fn commit_inbound_proposal_inner(
        &mut self,
        batch: CommitBatch<'_>,
        admission_receipts: &[admission::ReceiptInput],
    ) -> Result<Vec<Adopted>, LedgerError> {
        let records = self.prepare_control_records(&batch)?;
        let records = self.append_lifecycle_records(&records)?;
        for index in batch.indices {
            if let Some(record) = &index.recovered_authorization {
                if self.exact_authorization(&record.txid)?.is_none() {
                    self.f1_authorize_exact(record)?;
                }
            }
        }
        let journal_sequence = self.log_length()?;
        let CommitBatch {
            sighted,
            merged,
            seen,
            cursor,
            acknowledged,
            published,
            updates,
            artifacts,
            recovery,
            controls,
            indices,
            introducers,
            peer_sql_charges,
            tickets: _,
        } = batch;
        self.check_durable()?;
        let adopted = self.transaction(|transaction| {
        // Sightings first, so a motion first seen in this batch and merged into
        // in the same batch both land.
        let mut adopted = Vec::with_capacity(sighted.len());
        for sighting in sighted {
            let adoption=Self::sight(
                transaction,
                sighting.header,
                sighting.psbt,
                FirstSeenFrom::Peer,
            )?;
            if adoption==Adopted::First {
                if let Some(owner)=introducers.get(&sighting.header.txid) {
                    if *owner>=20{return Err(LedgerError::ContextMismatch);}
                    transaction.execute("UPDATE motions SET intake_member=?2 WHERE txid=?1",rusqlite::params![sighting.header.txid.to_byte_array().as_slice(),*owner])?;
                }
            }
            adopted.push(adoption);
            if sighting.signing_complete {
                transaction.execute("UPDATE motions SET signing_complete=1 WHERE txid=?1",
                    [sighting.header.txid.to_raw_hash().to_byte_array().as_slice()]
                )?;
            }
        }
        for (txid, psbt) in merged {
            transaction.execute("UPDATE proposal_state SET activity_revision=activity_revision+1 WHERE txid=?1 AND EXISTS(SELECT 1 FROM motions m WHERE m.txid=?1 AND m.psbt<>?2)",rusqlite::params![txid.to_byte_array().as_slice(),psbt])?;
            let changed = transaction
                .execute(
                    "UPDATE motions SET psbt = ?2 WHERE txid = ?1",
                    rusqlite::params![txid.to_raw_hash().to_byte_array().as_slice(), psbt],
                )?;
            if changed != 1 {
                return Err(LedgerError::NoSuchMotion);
            }
        }
        for (txid,_) in merged {transaction.execute("UPDATE proposal_state SET peer_adopted=1 WHERE txid=?1",[txid.to_byte_array().as_slice()])?;}
        for artifact in artifacts {transaction.execute("UPDATE proposal_state SET peer_adopted=1 WHERE txid=?1",[artifact.txid.to_byte_array().as_slice()])?;}
        self.apply_proposal_controls(transaction,controls,&records,artifacts)?;
        for sighting in sighted {
            transaction.execute("UPDATE proposal_state SET peer_adopted=1 WHERE txid=?1",[sighting.header.txid.to_byte_array().as_slice()])?;
        }
        for index in indices {proposal_store::apply_index(transaction,index)?;}
        self.record_log_length(transaction,journal_sequence)?;
        for event_id in seen {
            transaction
                .execute(
                    "INSERT INTO inbox_seen (event_id, seen_at) VALUES (?1, 0)
                     ON CONFLICT(event_id) DO NOTHING",
                    [event_id.as_slice()],
                )?;
        }
        transaction.execute(
            "DELETE FROM inbox_seen WHERE rowid IN (
                SELECT rowid FROM inbox_seen ORDER BY rowid DESC LIMIT -1 OFFSET ?1)",
            [i64::try_from(MAX_SEEN_WRAPS).map_err(|_| LedgerError::Io)?],
        )?;
        for artifact in artifacts {
            self.retain_artifact(transaction, artifact, self.refresh_now)?;
        }
        admission::apply_receipts(transaction,admission_receipts)?;
        for input in admission_receipts {
            let bundle = input.bundle();
            self.retain_proposal_comment(transaction,&bundle.header.txid,bundle.artifact.author,bundle.artifact.logical_id,&bundle.header.memo)?;
        }
        resource_usage::commit_peer_sql_charges(transaction,peer_sql_charges)?;
        // In the same transaction as the merge, always. A cursor committed on
        // its own can outrun the events it stands for, and a cursor past an
        // unread event never comes back.
        if let Some((plane, max_created_at)) = cursor {
            transaction
                .execute(
                    "INSERT INTO cursor (plane, max_created_at) VALUES (?1, ?2)
                     ON CONFLICT(plane) DO UPDATE SET max_created_at = MAX(max_created_at, ?2)",
                    rusqlite::params![plane, i64::try_from(max_created_at).unwrap_or(i64::MAX)],
                )?;
        }
        // Acknowledgements are ORed in, never assigned: a mask captured before
        // a later turn's OK can never clear a bit a relay already earned. The
        // row count is ignored on purpose — an OK for a wrap F2 never stored
        // (nothing durable was promised) or one already pruned is not an error.
        for (event_id, mask) in acknowledged {
            Self::record_message_receipt(transaction, event_id, *mask, false)?;
            if *mask!=0{transaction.execute("UPDATE musig2_delivery SET accepted=1 WHERE event=?1",[event_id.as_slice()])?;}
            transaction
                .execute(
                    "UPDATE outbox SET relay_ok_mask = relay_ok_mask | ?2 WHERE event_id = ?1",
                    rusqlite::params![event_id.as_slice(), i64::from(*mask)],
                )?;
        }
        for update in updates {
            let (state,deadline,failures,reason)=match update.state {
                PublicationState::Pending{not_before,failures,reason}=>("pending",not_before,failures,reason),
                PublicationState::InFlight{sent_at,failures}=>("in_flight",sent_at,failures,None),
                PublicationState::Blocked{reason}=>("blocked",0,0,Some(reason)),
                PublicationState::Acknowledged=>("acknowledged",0,0,None),
            };
            transaction.execute(
                "INSERT INTO outbox_attempts(event_id,relay,state,deadline,failures,reason)
                 SELECT ?1,?2,?3,?4,?5,?6 WHERE EXISTS(SELECT 1 FROM outbox WHERE event_id=?1)
                 ON CONFLICT(event_id,relay) DO UPDATE SET state=?3,deadline=?4,failures=?5,reason=?6
                 WHERE outbox_attempts.state <> 'acknowledged'",
                rusqlite::params![update.event_id.as_slice(),i64::from(update.relay),state,i64::try_from(deadline).map_err(|_|LedgerError::Io)?,i64::from(failures),reason.map(Rejection::code)]
            )?;
        }
        recovery::commit(transaction, recovery)?;
        self.commit_maintenance_outcomes(transaction, acknowledged, published, updates)?;
        // A row leaves only when every relay has answered: `published` is
        // built from rows whose every attempt is done.
        for event_id in published {
            transaction.execute(
                "UPDATE tally_supply_announcements SET acknowledged=acknowledged |
                 CASE WHEN offer_event=?1 THEN 1 ELSE 2 END
                 WHERE allocation=(SELECT nonce_allocation FROM outbox WHERE event_id=?1)
                 AND (offer_event=?1 OR head_event=?1)",
                [event_id.as_slice()],
            )?;
            Self::record_message_receipt(transaction, event_id, 0, true)?;
            transaction.execute("UPDATE musig2_delivery SET accepted=1 WHERE event=?1",[event_id.as_slice()])?;
            transaction
                .execute(
                    "DELETE FROM outbox WHERE event_id = ?1",
                    [event_id.as_slice()],
                )?;
        }
        #[cfg(any(test, feature = "test-support"))]
        Cut::BeforeInboundCommit.reached();
        Ok(adopted)
        })?;
        #[cfg(any(test, feature = "test-support"))]
        Cut::AfterInboundCommit.reached();
        Ok(adopted)
    }

    /// F4: record that a broadcast is about to be attempted.
    ///
    /// # Errors
    ///
    /// If the transaction cannot be committed.
    pub fn f4_arm_broadcast(&mut self, txid: &Txid, at: u64) -> Result<u64, LedgerError> {
        self.check_durable()?;
        self.ensure_admission_ready(txid)?;
        if at > i64::MAX as u64 {
            return Err(LedgerError::Capacity);
        }
        if !self.holds_motion(txid)? {
            return Err(LedgerError::NoSuchMotion);
        }
        if self
            .proposal_lifecycle(txid)?
            .is_some_and(|state| !state.permits_dispatch())
        {
            return Err(LedgerError::ProposalClosed);
        }
        if !self
            .proposal_lifecycle(txid)?
            .is_some_and(|s| s.broadcast_attempted)
        {
            self.commit_lifecycle_records(&[
                crate::store::proposals::LifecycleJournal::BroadcastAttempt {
                    txid: txid.to_byte_array(),
                    at,
                },
            ])?;
        }
        // Every retry updates durable pacing/outcome identity, while the
        // rollback-protected possibly-sent fact is written only once.
        self.transaction(|tx| {
            tx.execute(
                "UPDATE motions SET broadcast_attempted_at=?2 WHERE txid=?1",
                rusqlite::params![
                    txid.to_byte_array().as_slice(),
                    i64::try_from(at).map_err(|_| LedgerError::Capacity)?
                ],
            )?;
            broadcast_state::arm_tx(tx, txid, at)
        })
    }

    /// Create the row if this is a first sighting, or say what the arrival
    /// tried to do to a header that is already fixed.
    ///
    /// The primary-key upsert enforces the set-once rule and records
    /// alterations, in the caller's atomic transaction.
    ///
    /// `from` is a parameter of this private helper and of nothing public: F2
    /// passes `Mine` and F3 passes `Peer`, so provenance is structural rather
    /// than something a caller states and could misstate.
    fn sight(
        transaction: &rusqlite::Transaction<'_>,
        header: &Header,
        psbt: &[u8],
        from: FirstSeenFrom,
    ) -> Result<Adopted, LedgerError> {
        let altered: Option<i64> = transaction
            .query_row(
                // Read with `query_row`: a statement that returns rows is not
                // one `execute` will run.
                //
                // `IS NOT` on `replaces` is load-bearing. It is the null-safe
                // inequality, so a header that adds a replacement claim where
                // there was none is caught; `<>` would evaluate to NULL against
                // a NULL column and the branch would never fire.
                "INSERT INTO motions
                     (txid, psbt, memo, proposer_slot, replaces, first_seen_from, intake_member)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?4)
                 ON CONFLICT(txid) DO NOTHING
                 RETURNING altered",
                rusqlite::params![
                    header.txid.to_raw_hash().to_byte_array().as_slice(),
                    psbt,
                    header.memo.as_str(),
                    i64::from(header.proposer_slot),
                    header
                        .replaces
                        .map(|txid| txid.to_raw_hash().to_byte_array().to_vec()),
                    from.as_text(),
                ],
                |row| row.get(0),
            )
            .optional()?;
        // Transaction admission does not impose an application-level deadline.
        if bitcoin::Psbt::deserialize(psbt).is_ok() {
            transaction
                .execute(
                    "UPDATE proposal_state SET is_transaction=1 WHERE txid=?1",
                    [header.txid.to_byte_array().as_slice()],
                )?;
        }

        Ok(match altered {
            // A fresh insert never takes the update branch, so the count is
            // still its default.
            Some(0) => Adopted::First,
            // The update branch always increments, so it is never zero.
            Some(_) => Adopted::Altered,
            // The conflict fired and the condition was false: the header is
            // the one already stored, and nothing was touched.
            None => Adopted::Same,
        })
    }

    /// Whether an outer envelope remains in the bounded delivery cache.
    ///
    /// Useful original actions are independently deduplicated by their signed
    /// inner identity. Invalid ciphertext is never persisted in this cache.
    ///
    /// # Errors
    /// If the database cannot be read.
    pub fn seen(&self, event_id: &[u8; 32]) -> Result<bool, LedgerError> {
        self.store
            .connection
            .query_row(
                "SELECT 1 FROM inbox_seen WHERE event_id = ?1",
                [event_id.as_slice()],
                |_| Ok(()),
            )
            .optional()
            .map(|found| found.is_some())
            .map_err(|_| LedgerError::Io)
    }

    /// Whether an invalid outer event is already in this process's bounded cache.
    #[must_use]
    pub fn rejected(&self, event_id: &[u8; 32]) -> bool {
        self.rejected.borrow().contains(event_id)
    }

    /// Remember a permanent rejection without growing persistent wallet state.
    pub fn remember_rejected(&self, event_id: [u8; 32]) {
        let mut rejected = self.rejected.borrow_mut();
        if rejected.contains(&event_id) {
            return;
        }
        if rejected.len() == MAX_REJECTED_WRAPS {
            rejected.pop_front();
        }
        rejected.push_back(event_id);
    }

    /// Whether an original signed action has already been durably retained.
    pub fn has_artifact(&self, logical_id: &[u8; 32]) -> Result<bool, LedgerError> {
        self.store
            .connection
            .query_row(
                "SELECT 1 FROM retained_artifacts WHERE logical_id=?1",
                [logical_id.as_slice()],
                |_| Ok(()),
            )
            .optional()
            .map(|row| row.is_some())
            .map_err(|_| LedgerError::Io)
    }

    /// Whether this device crossed F1 for a transaction, including before F2.
    /// The protected log, not relay history or the outer delivery cache, owns it.
    #[must_use]
    pub fn has_signing_intent(&self, txid: &Txid) -> bool {
        self.approved_headers.contains(txid)
    }

    /// Unapproved peer proposals first introduced by one authenticated member.
    ///
    /// A local signature or locally verified threshold-complete PSBT removes
    /// a proposal from this intake quota. The motion and evidence stay retained;
    /// an offline observer needs neither personal approval nor a broadcast.
    pub fn pending_peer_motions(&self, member_slot: u8) -> Result<usize, LedgerError> {
        self.store
            .connection
            .query_row(
                "SELECT COUNT(*) FROM motions m JOIN proposal_state s ON s.txid=m.txid WHERE m.intake_member=?1 AND m.first_seen_from='peer'
             AND m.signed_by_me_at IS NULL AND m.signing_complete=0 AND s.own_cells=0 AND s.closed_declines=0 AND s.local_declined=0 AND s.local_stopped=0 AND s.chain_confirmed_conflict=0 AND s.chain_own_present=0 AND NOT EXISTS(SELECT 1 FROM temp.journal_authorizations a WHERE a.txid=m.txid)",
                [i64::from(member_slot)],
                |row| row.get(0),
            )
            .map_err(|_| LedgerError::Io)
    }

    /// Original useful signed spend evidence for a motion, in retained order.
    ///
    /// These records survive completed outbox pruning. Initial formation uses
    /// its durable authenticated F0 proof/state records; this is not a generic
    /// formation-history archive or a lost-installation backup format.
    pub fn retained_artifacts(&self, txid: &Txid) -> Result<Vec<RetainedArtifact>, LedgerError> {
        let mut statement = self.store.connection.prepare(
            "SELECT logical_id,author,seal_json FROM retained_artifacts WHERE txid=?1 ORDER BY rowid",
        )?;
        let rows = statement
            .query_map([txid.to_raw_hash().to_byte_array().as_slice()], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                ))
            })?;
        rows.map(|row| {
            let (logical_id, author, seal_json) = row.map_err(|_| LedgerError::Io)?;
            Ok(RetainedArtifact {
                logical_id: logical_id.try_into().map_err(|_| LedgerError::Io)?,
                author: XOnlyPublicKey::from_slice(&author).map_err(|_| LedgerError::Io)?,
                seal_json,
                txid: *txid,
            })
        })
        .collect()
    }

    fn retain_artifact(
        &self,
        tx: &rusqlite::Transaction<'_>,
        artifact: &RetainedArtifact,
        now: u64,
    ) -> Result<(), LedgerError> {
        tx.execute(
            "INSERT INTO retained_artifacts(logical_id,author,seal_json,txid,retained_at,next_refresh_at) VALUES(?1,?2,?3,?4,?5,?6)
             ON CONFLICT(logical_id) DO NOTHING",
            rusqlite::params![
                artifact.logical_id.as_slice(),
                artifact.author.serialize().as_slice(),
                artifact.seal_json,
                artifact.txid.to_raw_hash().to_byte_array().as_slice(),
                now,
                now.saturating_add(crate::table::republication::delay(&self.refresh_publisher, &artifact.logical_id, false))
            ],
        )?;
        Ok(())
    }

    #[cfg(test)]
    /// Persist a fresh envelope for already retained evidence before publication.
    /// Signing obligations and original attribution are unchanged.
    pub fn enqueue_republication(
        &mut self,
        txid: &Txid,
        row: OutboxRow<'_>,
    ) -> Result<(), LedgerError> {
        self.enqueue_republication_classified(txid, row, false)
    }

    /// Queue an explicit retained envelope with its native lifecycle classification.
    pub fn enqueue_republication_classified(
        &mut self,
        txid: &Txid,
        row: OutboxRow<'_>,
        is_control: bool,
    ) -> Result<(), LedgerError> {
        self.check_durable()?;
        let plan = self.preflight_optional_delivery_sql(
            txid,
            *row.event_id,
            row.event_json.len() as u64 + 8192,
        )?;
        if !self
            .proposal_lifecycle(txid)?
            .is_some_and(|state| state.permits_publication(is_control))
        {
            return Err(LedgerError::ProposalClosed);
        }
        self.transaction(|tx| {
            if tx
                .query_row(
                    "SELECT 1 FROM retained_artifacts WHERE txid=?1 LIMIT 1",
                    [txid.to_raw_hash().to_byte_array().as_slice()],
                    |_| Ok(()),
                )
                .optional()?
                .is_none()
            {
                return Err(LedgerError::NoSuchMotion);
            }
            tx.execute(
                "INSERT INTO outbox(event_id,txid,event_json,relay_list_hash,size_class,created_at)
                 VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT(event_id) DO NOTHING",
                rusqlite::params![
                    row.event_id.as_slice(),
                    txid.to_raw_hash().to_byte_array().as_slice(),
                    row.event_json,
                    row.relay_list_hash.as_slice(),
                    row.size_class,
                    i64::try_from(row.created_at).map_err(|_| LedgerError::Io)?
                ],
            )?;
            tx.execute("INSERT OR IGNORE INTO proposal_publications(event_id,txid,is_control) VALUES(?1,?2,?3)",rusqlite::params![row.event_id.as_slice(),txid.to_byte_array().as_slice(),is_control])?;
            local_delivery_consumption::apply_delivery_consumption(tx,&plan)?;
            Ok(())
        })
    }

    pub(crate) fn enqueue_contribution_wrap_scoped(
        &mut self,
        txid: &Txid,
        row: OutboxRow<'_>,
        artifact: &RetainedArtifact,
        now: u64,
        scope: Option<[u8; 32]>,
    ) -> Result<(), LedgerError> {
        self.check_durable()?;
        let plan = self.preflight_delivery_sql(
            txid,
            *row.event_id,
            (row.event_json.len() + artifact.seal_json.len() + 8192) as u64,
            scope,
        )?;
        if artifact.txid != *txid {
            return Err(LedgerError::ContextMismatch);
        }
        if !self
            .proposal_lifecycle(txid)?
            .is_some_and(|state| state.permits_publication(false))
        {
            return Err(LedgerError::ProposalClosed);
        }
        self.transaction(|tx| {
            self.retain_artifact(tx, artifact, now)?;
            tx.execute("INSERT OR IGNORE INTO musig2_delivery(event,logical) VALUES(?1,?2)",rusqlite::params![row.event_id.as_slice(),artifact.logical_id.as_slice()])?;
            tx.execute(
                "INSERT INTO outbox(event_id,txid,event_json,relay_list_hash,size_class,created_at)
                 VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT(event_id) DO NOTHING",
                rusqlite::params![
                    row.event_id.as_slice(),
                    txid.to_raw_hash().to_byte_array().as_slice(),
                    row.event_json,
                    row.relay_list_hash.as_slice(),
                    row.size_class,
                    i64::try_from(row.created_at).map_err(|_| LedgerError::Io)?
                ],
            )?;
            tx.execute(
                "INSERT OR IGNORE INTO proposal_publications(event_id,txid,is_control) VALUES(?1,?2,0)",
                rusqlite::params![row.event_id.as_slice(), txid.to_byte_array().as_slice()],
            )?;
            local_delivery_consumption::apply_delivery_consumption(tx,&plan)?;
            Ok(())
        })
    }


    /// Where one plane's cursor got to, as F3 last committed it.
    ///
    /// # Errors
    ///
    /// If the database cannot be read.
    pub fn cursor(&self, plane: Plane) -> Result<Option<u64>, LedgerError> {
        self.store
            .connection
            .query_row(
                "SELECT max_created_at FROM cursor WHERE plane = ?1",
                [plane.cursor_key()],
                |row| row.get::<_, i64>(0),
            )
            .optional()?
            .map(|at| u64::try_from(at).map_err(|_| LedgerError::Io))
            .transpose()
    }

    fn holds_motion(&self, txid: &Txid) -> Result<bool, LedgerError> {
        self.store
            .connection
            .query_row(
                "SELECT 1 FROM motions WHERE txid = ?1",
                [txid.to_raw_hash().to_byte_array().as_slice()],
                |_| Ok(()),
            )
            .optional()
            .map(|found| found.is_some())
            .map_err(|_| LedgerError::Io)
    }

    #[cfg(test)]
    /// Retain an admitted local proposal before returning its review handle.
    ///
    /// This grants no signing authority and queues no relay publication. It
    /// makes the reviewed baseline available after a crash at the F1 fence.
    /// Existing artifacts and headers are never replaced by preparing again.
    ///
    /// # Errors
    /// If the database cannot durably retain the proposal.
    pub fn prepare_motion(&mut self, header: &Header, psbt: &[u8]) -> Result<Adopted, LedgerError> {
        self.check_durable()?;
        if self.is_settled(&header.txid)? {
            return Err(LedgerError::ProposalClosed);
        }
        if !self.holds_motion(&header.txid)? {
            self.preflight_optional_sql((psbt.len() + header.memo.len() + 4096) as u64)?;
        }
        self.transaction(|transaction| {
            let adopted = Self::sight(transaction, header, psbt, FirstSeenFrom::Mine)?;
            Ok(adopted)
        })
    }

    /// Enumerate retained motions in stable transaction-identifier order.
    ///
    /// # Errors
    /// If a row cannot be read or contains a malformed transaction identifier.
    pub fn motion_ids(&self) -> Result<Vec<Txid>, LedgerError> {
        let mut statement = self
            .store
            .connection
            .prepare("SELECT txid FROM motions ORDER BY txid")?;
        let rows = statement
            .query_map([], |row| row.get::<_, Vec<u8>>(0))?;
        rows.map(|row| {
            let bytes = row.map_err(|_| LedgerError::Io)?;
            Txid::from_slice(&bytes).map_err(|_| LedgerError::Io)
        })
        .collect()
    }

    /// One motion as this device holds it, or nothing.
    ///
    /// # Errors
    ///
    /// If the database cannot be read, or a row does not decode: a
    /// `proposer_slot` outside a byte, a `replaces` that is not thirty-two
    /// bytes, or a `first_seen_from` outside its two values is a corrupted row
    /// rather than one to coerce into range.
    pub fn motion(&self, txid: &Txid) -> Result<Option<StoredMotion>, LedgerError> {
        let row = self
            .store
            .connection
            .query_row(
                "SELECT psbt, memo, proposer_slot, replaces, first_seen_from, altered,
                        signed_by_me_at, broadcast_attempted_at, intake_member, signing_complete
                   FROM motions WHERE txid = ?1",
                [txid.to_raw_hash().to_byte_array().as_slice()],
                |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, Option<Vec<u8>>>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, i64>(5)?,
                        row.get::<_, Option<i64>>(6)?,
                        row.get::<_, Option<i64>>(7)?,
                        row.get::<_, u8>(8)?,
                        row.get::<_, bool>(9)?,
                    ))
                },
            )
            .optional()?;

        let Some((
            psbt,
            memo,
            slot,
            replaces,
            from,
            altered,
            signed,
            broadcast,
            intake_member,
            signing_complete,
        )) = row
        else {
            return Ok(None);
        };
        let replaces = match replaces {
            None => None,
            Some(bytes) => Some(Txid::from_raw_hash(
                bitcoin::hashes::sha256d::Hash::from_byte_array(
                    bytes.try_into().map_err(|_| LedgerError::Io)?,
                ),
            )),
        };
        Ok(Some(StoredMotion {
            intake_member,
            signing_complete,
            header: Header {
                txid: *txid,
                memo,
                proposer_slot: u8::try_from(slot).map_err(|_| LedgerError::Io)?,
                replaces,
            },
            first_seen_from: FirstSeenFrom::from_text(&from).ok_or(LedgerError::Io)?,
            psbt,
            altered: u64::try_from(altered).map_err(|_| LedgerError::Io)?,
            signed_by_me_at: signed.map(|at| u64::try_from(at).unwrap_or(0)),
            broadcast_attempted_at: broadcast.map(|at| u64::try_from(at).unwrap_or(0)),
        }))
    }

    #[cfg(test)]
    /// How many arrivals, across every motion, tried to change a header that
    /// was already fixed.
    ///
    /// Should be zero. Non-zero means a member is forwarding a transaction with
    /// different words attached, which is worth telling somebody about even
    /// though nothing was lost — and unlike the count this replaces, it is
    /// still here after a restart.
    ///
    /// # Errors
    ///
    /// If the database cannot be read.
    pub fn altered_headers(&self) -> Result<u64, LedgerError> {
        let total: i64 = self
            .store
            .connection
            .query_row("SELECT COALESCE(SUM(altered), 0) FROM motions", [], |row| {
                row.get(0)
            })?;
        u64::try_from(total).map_err(|_| LedgerError::Io)
    }

    /// Every wrap this device still owes relays, oldest first.
    ///
    /// F2 records a wrap before anything is sent, and stores its exact bytes so
    /// that a republish keeps the identifier a relay already acknowledged. That
    /// is only worth the row if something reads it back after a restart —
    /// without this, a device killed between recording a wrap and sending it
    /// would carry the obligation in a table nobody opens, and the guarantee
    /// the column comments describe would not be reachable from anywhere.
    ///
    /// Ordered by mint time, then identifier: relays are served oldest-first,
    /// and two wraps minted in the same second must still have one order rather
    /// than whichever SQLite happens to return.
    ///
    /// # Errors
    ///
    /// If the database cannot be read.
    pub fn owed(&self) -> Result<Vec<OwedWrap>, LedgerError> {
        self.owed_matching("1")
    }

    /// Qualification only: include nonce/control obligations, without loading
    /// envelopes. The UI's proposal outbox count intentionally excludes them.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn qualification_outbox_count(&self) -> Result<u64, LedgerError> {
        self.ensure_usable()?;
        self.store
            .connection
            .query_row("SELECT COUNT(*) FROM outbox", [], |row| row.get(0))
            .map_err(|_| LedgerError::Io)
    }

    /// Durable per-relay publication state, restored only with its owed wrap.
    pub fn publication_updates(&self) -> Result<Vec<PublicationUpdate>, LedgerError> {
        let mut statement=self.store.connection.prepare("SELECT event_id,relay,state,deadline,failures,reason FROM outbox_attempts ORDER BY event_id,relay")?;
        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, u8>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, u64>(3)?,
                    row.get::<_, u32>(4)?,
                    row.get::<_, Option<String>>(5)?,
                ))
            })?;
        rows.map(|row| {
            let (id, relay, state, deadline, failures, reason) =
                row.map_err(|_| LedgerError::Io)?;
            let reason = reason
                .as_deref()
                .map(|reason| Rejection::from_code(reason).ok_or(LedgerError::Io))
                .transpose()?;
            let state = match state.as_str() {
                "pending" => PublicationState::Pending {
                    not_before: deadline,
                    failures,
                    reason,
                },
                "in_flight" if reason.is_none() => PublicationState::InFlight {
                    sent_at: deadline,
                    failures,
                },
                "blocked" => PublicationState::Blocked {
                    reason: reason.ok_or(LedgerError::Io)?,
                },
                "acknowledged" if reason.is_none() => PublicationState::Acknowledged,
                _ => return Err(LedgerError::Io),
            };
            Ok(PublicationUpdate {
                event_id: id.try_into().map_err(|_| LedgerError::Io)?,
                relay,
                state,
            })
        })
        .collect()
    }

    /// Fixture-only raw SQL access, borrowed under the ledger's writer lease.
    #[must_use]
    #[cfg(any(test, feature = "test-support"))]
    pub fn connection(&self) -> &Connection {
        &self.store.connection
    }

    /// Refuse any further operation after an uncertain persistence outcome.
    pub fn ensure_usable(&self) -> Result<(), LedgerError> {
        if self.poisoned.get() {
            Err(LedgerError::ReopenRequired)
        } else if self.journal_pending {
            if self.journal_pending_owner.upgrade().is_some() {
                Err(LedgerError::Pending)
            } else {
                Err(LedgerError::ReopenRequired)
            }
        } else {
            Ok(())
        }
    }

    /// Retire an owner whose ephemeral effects could not be rebuilt safely.
    pub(crate) fn require_reopen(&self) {
        self.poisoned.set(true);
    }

    #[cfg(test)]
    pub(crate) fn test_prepare_latch(&mut self, record: &LatchRecord) -> JournalAppend {
        self.prepare_journal_append(&record.fixture_payload())
            .unwrap()
    }

    #[cfg(test)]
    pub(crate) fn test_complete_append(
        &mut self,
        receipt: JournalReceipt,
    ) -> Result<(), LedgerError> {
        self.complete_journal_append(receipt)
    }

    /// One of exactly two places a barrier is spent.
    #[track_caller]
    fn commit(&self, transaction: rusqlite::Transaction<'_>) -> Result<(), LedgerError> {
        if transaction.commit().is_err() {
            self.poisoned.set(true);
            return Err(LedgerError::ReopenRequired);
        }
        self.barriers.charge();
        #[cfg(debug_assertions)]
        if std::env::var_os("MDK_TALLY_TRACE_SQL").is_some() {
            let site = std::panic::Location::caller();
            eprintln!(
                "Tally SQL commit: site={}:{} barriers={} history={:02x?}",
                site.file().rsplit('/').next().unwrap_or("unknown"),
                site.line(),
                self.barriers.count(),
                self.history_identity()
            );
        }
        Ok(())
    }

    pub(in crate::store) fn with_journal_index<T>(
        &self,
        read: impl FnOnce(&super::proposal_journal::JournalIndex) -> Result<T, LedgerError>,
    ) -> Result<T, LedgerError> {
        self.ensure_usable()?;
        let metadata = crate::os::fs::metadata(&self.log_path).map_err(|_| LedgerError::Io)?;
        let stamp = (metadata.len(), metadata.modified().ok());
        let refresh = self
            .journal_index
            .borrow()
            .as_ref()
            .is_none_or(|index| index.stamp != stamp);
        if refresh {
            let rebuilt = match self.store.checkpoint_meta {
                Some(meta) => super::proposal_journal::JournalIndex::read_checkpoint(
                    &self.layout,
                    &self.store.install,
                    meta,
                )?,
                None => super::proposal_journal::JournalIndex::read(
                    &self.log_path,
                    &self.store.install,
                )?,
            };
            self.install_journal_index(rebuilt)?;
        }
        read(
            self.journal_index
                .borrow()
                .as_ref()
                .ok_or(LedgerError::Io)?,
        )
    }

    fn install_journal_index(
        &self,
        index: super::proposal_journal::JournalIndex,
    ) -> Result<(), LedgerError> {
        self.store
            .connection
            .execute("DELETE FROM temp.journal_authorizations", [])?;
        for id in index.authorizations.keys() {
            self.store.connection.execute(
                "INSERT INTO temp.journal_authorizations(txid) VALUES(?1)",
                [id.to_byte_array().as_slice()],
            )?;
        }
        self.refresh_fixed_projection(&index)?;
        *self.journal_index.borrow_mut() = Some(index);
        Ok(())
    }

    pub(in crate::store) fn append_journal_payload(
        &mut self,
        payload: &[u8],
    ) -> Result<(), LedgerError> {
        let append = self.prepare_journal_append(payload)?;
        let receipt = append.write()?;
        self.complete_journal_append(receipt)
    }

    fn log_length(&self) -> Result<u64, LedgerError> {
        self.with_journal_index(|index| Ok(index.next_sequence - 1))
    }

    fn record_log_length(
        &self,
        transaction: &rusqlite::Transaction<'_>,
        sequence: u64,
    ) -> Result<(), LedgerError> {
        let changed = transaction
            .execute(
                "UPDATE latch_meta SET last_log_seq = ?1 WHERE id = 1",
                [i64::try_from(sequence).unwrap_or(i64::MAX)],
            )?;
        if changed == 1 {
            Ok(())
        } else {
            Err(LedgerError::ContextMismatch)
        }
    }

    /// Re-checked at every ordering, never trusted from open. An ordering
    /// waits while a signing cleanup holds the barrier count.
    fn check_durable(&self) -> Result<(), LedgerError> {
        self.ensure_usable()?;
        if self.barriers.held() {
            return Err(LedgerError::Pending);
        }
        sqlite::validate_pragmas(&self.store.connection).map_err(|_| LedgerError::Undurable)
    }
}

fn encode_outpoint(outpoint: &OutPoint) -> Vec<u8> {
    let mut bytes = outpoint.txid.to_raw_hash().to_byte_array().to_vec();
    bytes.extend_from_slice(&outpoint.vout.to_be_bytes());
    bytes
}

fn decode_outpoint(bytes: &[u8]) -> Option<OutPoint> {
    Some(OutPoint {
        txid: decode_txid(bytes.get(..32)?)?,
        vout: u32::from_be_bytes(bytes.get(32..36)?.try_into().ok()?),
    })
}

fn decode_txid(bytes: &[u8]) -> Option<Txid> {
    Some(Txid::from_raw_hash(
        bitcoin::hashes::sha256d::Hash::from_byte_array(bytes.try_into().ok()?),
    ))
}

fn same_coins(a: &[bitcoin::OutPoint], b: &[bitcoin::OutPoint]) -> bool {
    a.len() == b.len() && a.iter().collect::<std::collections::BTreeSet<_>>() == b.iter().collect()
}

#[cfg(test)]
mod tests;

fn exactly_one(result: rusqlite::Result<usize>) -> Result<(), LedgerError> {
    match result? {
        1 => Ok(()),
        _ => Err(LedgerError::ContextMismatch),
    }
}

#[path = "frost_formation.rs"]
pub(crate) mod frost_formation;
