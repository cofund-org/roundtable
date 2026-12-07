//! Named places a process may be killed, so a crash can be aimed.
//!
//! Scenario (c) requires a device to die between two specific durability
//! orderings and a successor to resume from the store alone. A crash that
//! cannot be aimed does not test that: it tests whatever happened to be
//! running, which on a fast machine is almost never the window that matters.
//!
//! # Why this is compiled in rather than a test-only shim
//!
//! The cut has to land *inside* the ordering, between a log append and a
//! database commit, and that is code the product runs. A test-only copy of the
//! ordering would be a second implementation of the one thing in the crate that
//! must not have two implementations. So the points are named here, cost a
//! single environment read at a boundary that already does file I/O, and are
//! inert unless the variable names one.
//!
//! Blob storage and incoming message fault injection are enabled only in tests
//! and test-support builds. Production writes use the same durability ordering.

#[cfg(any(test, feature = "test-support"))]
#[path = "proposer_observer.rs"]
pub mod proposer;

#[cfg(any(test, feature = "test-support"))]
#[path = "completion_observer.rs"]
pub mod completion;

#[cfg(any(test, feature = "test-support"))]
#[path = "nonce_resource_observer.rs"]
pub mod nonce_resources;

#[cfg(any(test, feature = "test-support"))]
static TALLY_PRIVATE_HITS: [std::sync::atomic::AtomicU64; 3] =
    [const { std::sync::atomic::AtomicU64::new(0) }; 3];

/// Process-lifetime counts of actual entry, computation and save boundaries.
/// Integration tests must run in isolation and compare deltas. These observations
/// survive public-result recovery/cleanup but confer no authority and are never
/// restored from a wallet. Shipping consumers must not enable test-support.
#[cfg(any(test, feature = "test-support"))]
pub fn tally_private_hits() -> [u64; 3] {
    std::array::from_fn(|i| TALLY_PRIVATE_HITS[i].load(std::sync::atomic::Ordering::SeqCst))
}

#[cfg(any(test, feature = "test-support"))]
type PrivateHitsByManifest = std::collections::BTreeMap<(u8, [u8; 32]), [u64; 3]>;
#[cfg(any(test, feature = "test-support"))]
static TALLY_PRIVATE_BY_MANIFEST: std::sync::Mutex<PrivateHitsByManifest> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

/// Attribute the same process-local boundaries to their immutable session and
/// signer. Aggregate counts alone can confuse an independent same-payment route
/// with the originally selected cosigner. Never persisted or used as authority.
#[cfg(any(test, feature = "test-support"))]
pub fn tally_private_hits_for(author: u8, manifest: [u8; 32]) -> [u64; 3] {
    TALLY_PRIVATE_BY_MANIFEST
        .lock()
        .unwrap()
        .get(&(author, manifest))
        .copied()
        .unwrap_or([0; 3])
}

#[cfg(any(test, feature = "test-support"))]
impl Cut {
    pub(crate) fn tally_reached(self, author: u8, manifest: [u8; 32]) {
        let index = match self {
            Self::TallyPrivateEntered => 0,
            Self::TallyPrivateComputed => 1,
            Self::TallyPrivateSaved => 2,
            _ => panic!("not a Tally private boundary"),
        };
        {
            let mut counts = TALLY_PRIVATE_BY_MANIFEST.lock().unwrap();
            counts.entry((author, manifest)).or_default()[index] += 1;
        }
        self.reached();
    }
}

/// A point at which a process may be told to die.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Cut {
    /// Proposer output reference is synced, before its owner adopts the receipt.
    #[cfg(any(test, feature = "test-support"))]
    FixedProposerRecorded,
    /// Public proposer plan slot is synced, before its atomic rename.
    #[cfg(any(test, feature = "test-support"))]
    FixedProposerPlanSlotSynced,
    /// Public proposer plan is durable, before consent and its reference.
    #[cfg(any(test, feature = "test-support"))]
    FixedProposerPlanStored,
    /// Atomic proposer consent/reference is durable, before receipt adoption.
    #[cfg(any(test, feature = "test-support"))]
    FixedProposerPlanRecorded,
    /// The Tally supply tombstone is durable, before marker follow-through.
    #[cfg(any(test, feature = "test-support"))]
    TallySupplyRetired,
    /// Encrypted nonce domain is durable, before its protected reference.
    #[cfg(any(test, feature = "test-support"))]
    TallyNonceDomainStored,
    /// Nonce-domain reference is durable, before receipt adoption.
    #[cfg(any(test, feature = "test-support"))]
    TallyNonceDomainRecorded,
    /// Tally component entry is durable, before its backend call.
    #[cfg(any(test, feature = "test-support"))]
    TallyPrivateEntered,
    /// Tally component output exists in memory but is not yet durable.
    #[cfg(any(test, feature = "test-support"))]
    TallyPrivateComputed,
    /// One verified public Tally component is durable.
    #[cfg(any(test, feature = "test-support"))]
    TallyPrivateSaved,
    /// Retired Tally offer/outbox SQL is removed, before dropping its journal mapping.
    #[cfg(any(test, feature = "test-support"))]
    TallySupplySqlRemoved,
    /// Ordinary retirement proof wraps are durable, before courier dispatch.
    #[cfg(any(test, feature = "test-support"))]
    TallyNoticeQueued,
    /// Retirement notice receipt is protected, before disposable SQL cleanup.
    #[cfg(any(test, feature = "test-support"))]
    TallyNoticeAccepted,
    /// Accepted notice rows are removed, before unreferenced proof cleanup.
    #[cfg(any(test, feature = "test-support"))]
    TallyNoticeSqlRemoved,
    /// Unreferenced accepted notice proofs have been cleaned.
    #[cfg(any(test, feature = "test-support"))]
    TallyNoticeProofsRemoved,
    /// Tally retired-window cleanup is durable.
    #[cfg(any(test, feature = "test-support"))]
    TallySupplyCleaned,
    /// Fresh Tally offer and allocation are durable, before returning a live token.
    #[cfg(any(test, feature = "test-support"))]
    TallySupplyGenerated,
    /// Tally checkpoint bytes are durable; its journal reference is not.
    #[cfg(any(test, feature = "test-support"))]
    TallyCheckpointStored,
    /// Tally checkpoint evidence is durable; cleanup/confirmation has not run.
    #[cfg(any(test, feature = "test-support"))]
    TallyCheckpointRecorded,
    /// Tally confirmation evidence is durable, without a restored private permit.
    #[cfg(any(test, feature = "test-support"))]
    TallyCheckpointConfirmed,
    /// S17: the settlement record is durable; files and rows are untouched.
    #[cfg(any(test, feature = "test-support"))]
    SettlementRecorded,
    /// S17: the settled payment's files are unlinked; its rows remain.
    #[cfg(any(test, feature = "test-support"))]
    SettlementFilesRemoved,
    /// S17: the settled payment's rows are deleted; the cleanup receipt is not.
    #[cfg(any(test, feature = "test-support"))]
    SettlementSqlDeleted,
    /// S17: the cleanup receipt is durable.
    #[cfg(any(test, feature = "test-support"))]
    SettlementCleaned,
    /// Recovered approval bytes are installed before their public-original file.
    #[cfg(any(test, feature = "test-support"))]
    FixedRecoveredApproval,
    /// Recovered approval and its original are staged before the joint record.
    #[cfg(any(test, feature = "test-support"))]
    FixedRecoveredApprovalOriginal,
    /// Public recovery and nonce unavailability are committed atomically.
    #[cfg(any(test, feature = "test-support"))]
    FixedRecoveredApprovalRecord,
    /// A waiting approval's recovered public template is pinned, before the
    /// original signature/publication references are committed.
    #[cfg(any(test, feature = "test-support"))]
    FixedRecoveredPlan,
    /// Recovered public manifest is durable, before original envelopes.
    #[cfg(any(test, feature = "test-support"))]
    FixedRecoveredManifest,
    /// Recovered original envelopes are durable, before the host fence.
    #[cfg(any(test, feature = "test-support"))]
    FixedRecoveredOriginals,
    /// One atomic recovered-result record is durable, before inbox completion.
    #[cfg(any(test, feature = "test-support"))]
    FixedRecoveredRecord,
    /// Proposer signature vector is in memory, before its public capsule.
    #[cfg(any(test, feature = "test-support"))]
    FixedProposerComputed,
    /// Proposer public result is synced in its slot, before rename.
    #[cfg(any(test, feature = "test-support"))]
    FixedProposerSlotSynced,
    /// Proposer public result is installed, before its host digest binding.
    #[cfg(any(test, feature = "test-support"))]
    FixedProposerStaged,
    /// Host digest binding is durable, before Produced is in the journal.
    #[cfg(any(test, feature = "test-support"))]
    FixedProposerBound,
    /// Produced is durable, before coordination originals are prepared.
    #[cfg(any(test, feature = "test-support"))]
    FixedProposerSaved,
    /// Original-message slot is synced before rename.
    #[cfg(any(test, feature = "test-support"))]
    FixedProposerOriginalsSlotSynced,
    /// Public originals are installed before their journal reference.
    #[cfg(any(test, feature = "test-support"))]
    FixedProposerOriginalsStored,
    /// The originals reference is synced before receipt adoption.
    #[cfg(any(test, feature = "test-support"))]
    FixedProposerOriginalsRecorded,
    /// The release record is synced before receipt adoption.
    #[cfg(any(test, feature = "test-support"))]
    FixedProposerReleaseRecorded,
    /// All coordination originals are saved, before release.
    #[cfg(any(test, feature = "test-support"))]
    FixedProposerOriginals,
    /// Publication release is durable, before any fragment is queued.
    #[cfg(any(test, feature = "test-support"))]
    FixedProposerReleased,
    /// All proposer SQL rows are written, before commit.
    #[cfg(any(test, feature = "test-support"))]
    FixedProposerQueueWritten,
    /// Proposer SQL committed, before its independent result is published.
    #[cfg(any(test, feature = "test-support"))]
    FixedProposerQueueCommitted,
    /// One exact original is queued; a multi-fragment proposal can remain.
    #[cfg(any(test, feature = "test-support"))]
    FixedProposerFragmentQueued,
    /// Verified threshold closure and budget release are durable, before SQL.
    #[cfg(any(test, feature = "test-support"))]
    FixedClosureJournal,
    /// Unused closed-payment slots are gone, before the cleanup receipt.
    #[cfg(any(test, feature = "test-support"))]
    FixedClosedSlotsRemoved,
    /// Closed-payment cleanup receipt is durable, before returning.
    #[cfg(any(test, feature = "test-support"))]
    FixedClosedFilesRetired,
    /// Final SQL growth credit is settled, before the remaining journal credit.
    #[cfg(any(test, feature = "test-support"))]
    FixedPublicSqlSettled,
    /// Final public work is settled, before returning to the caller.
    #[cfg(any(test, feature = "test-support"))]
    FixedPublicWorkSettled,
    /// Discard and unused signing-budget release are durable, before SQL.
    #[cfg(any(test, feature = "test-support"))]
    FixedDiscardJournal,
    /// Discard is visible in SQL, before unowned-file cleanup.
    #[cfg(any(test, feature = "test-support"))]
    FixedDiscardProjection,
    /// Public session bytes are synced in their reservation before rename.
    #[cfg(any(test, feature = "test-support"))]
    FixedSessionManifestSlotSynced,
    /// Authenticated originals are synced in their reservation before rename.
    #[cfg(any(test, feature = "test-support"))]
    FixedSessionEvidenceSlotSynced,
    /// A later session's public manifest is installed, before its originals.
    #[cfg(any(test, feature = "test-support"))]
    FixedSessionManifestInstalled,
    /// Both public capsules exist, before the protected session reference.
    #[cfg(any(test, feature = "test-support"))]
    FixedSessionEvidenceInstalled,
    /// A later session is durable, before its inbox projection is marked applied.
    #[cfg(any(test, feature = "test-support"))]
    FixedSessionRootSaved,
    /// Payment resource ownership is durable; physical slot allocation follows.
    #[cfg(any(test, feature = "test-support"))]
    FixedCapacityReserved,
    /// One child's physical slots are durable, before F1 consent.
    #[cfg(any(test, feature = "test-support"))]
    FixedCapacityChildAllocated,
    /// Host consumption is durable, but the exact nonce-use receipt is not.
    #[cfg(any(test, feature = "test-support"))]
    FixedAfterHostClaim,
    /// One complete nonce-use receipt is durable, before the next window.
    #[cfg(any(test, feature = "test-support"))]
    FixedAfterNonceClaim,
    /// All group/input shares exist in memory, before the saved approval.
    #[cfg(any(test, feature = "test-support"))]
    FixedBeforeApprovalSave,
    /// Public approval bytes are synced in their slot, before object rename.
    #[cfg(any(test, feature = "test-support"))]
    FixedApprovalSlotSynced,
    /// Public approval object is durable, before its journal reference.
    #[cfg(any(test, feature = "test-support"))]
    FixedApprovalInstalled,
    /// The approval reference is durable, before publication is prepared.
    #[cfg(any(test, feature = "test-support"))]
    FixedAfterApprovalSaved,
    /// The approval's public original is installed, before its journal reference.
    #[cfg(any(test, feature = "test-support"))]
    FixedPublicationInstalled,
    /// The approval's public original is referenced, before its release.
    #[cfg(any(test, feature = "test-support"))]
    FixedPublicationSaved,
    /// The approval's release is durable, before its outgoing message exists.
    #[cfg(any(test, feature = "test-support"))]
    FixedApprovalReleased,
    /// The approval's outgoing message is durably owed, before the caller continues.
    #[cfg(any(test, feature = "test-support"))]
    FixedApprovalQueued,
    /// First window only: the host counter exists at zero; the journal has not recorded that allocation began.
    #[cfg(any(test, feature = "test-support"))]
    FixedWindowCounterCreated,
    /// The host spent one generation; the journal has no window for it yet.
    #[cfg(any(test, feature = "test-support"))]
    FixedWindowGenerationSpent,
    /// The window is in the journal; its host mask does not exist yet.
    #[cfg(any(test, feature = "test-support"))]
    FixedWindowOpenedRecorded,
    /// The window and its empty host mask are durable; no offer is saved yet.
    #[cfg(any(test, feature = "test-support"))]
    FixedWindowOpened,
    /// The host mask is parked at retirement; the journal still lists the window as live.
    #[cfg(any(test, feature = "test-support"))]
    FixedWindowRetireMarked,
    /// The journal retired the window; its host mask still exists.
    #[cfg(any(test, feature = "test-support"))]
    FixedWindowRetiredRecorded,
    /// The host mask is gone; the journal still lists the retired window.
    #[cfg(any(test, feature = "test-support"))]
    FixedWindowMarkerRemoved,
    /// The journal forgot the window, before its own offer rows are dropped.
    #[cfg(any(test, feature = "test-support"))]
    FixedWindowCleaned,
    /// The window's own signed offer is saved, before its outgoing message exists.
    #[cfg(any(test, feature = "test-support"))]
    FixedOfferSaved,
    /// The offer's outgoing message is durably owed, before it is handed to the courier.
    #[cfg(any(test, feature = "test-support"))]
    FixedOfferQueued,
    /// The exact AdmissionEvidence blob is durable, before its ticket exists.
    #[cfg(any(test, feature = "test-support"))]
    AdmissionStaged,
    /// AdmissionPrepared is durable; protocol setup and F3 are still pending.
    #[cfg(any(test, feature = "test-support"))]
    AdmissionPrepared,
    /// F3's SQL receipt committed, before protected Applied is appended.
    #[cfg(any(test, feature = "test-support"))]
    AdmissionBeforeApplied,
    /// Protected Applied is durable, before the caller reports handled.
    #[cfg(any(test, feature = "test-support"))]
    AdmissionAfterApplied,
    /// Candidate checkpoint files are durable; SQL still names the old generation.
    #[cfg(any(test, feature = "test-support"))]
    CheckpointFiles,
    /// SQL prepared the exact candidate; the selector is still old.
    #[cfg(any(test, feature = "test-support"))]
    CheckpointSql,
    /// The selected generation is durable, before its in-memory owner is usable.
    #[cfg(any(test, feature = "test-support"))]
    CheckpointSelector,
    /// The old generation was retired after full selected-state validation.
    #[cfg(any(test, feature = "test-support"))]
    CheckpointRetired,
    /// Test-only process death after inbound SQL writes and before COMMIT.
    #[cfg(any(test, feature = "test-support"))]
    BeforeInboundCommit,
    /// Test-only process death after inbound COMMIT and before courier acknowledgement.
    #[cfg(any(test, feature = "test-support"))]
    AfterInboundCommit,
    /// After the latch log records `signing`, before the signer runs.
    ///
    /// The successor must find a durable intention to sign one txid, and must
    /// re-sign it byte-identically or refuse — never sign a different one.
    AfterSigningLatched,
    /// After the signer returns, before the merged state is committed.
    ///
    /// The window F1 exists to cover: a signature exists in memory and nothing
    /// durable records it, so the successor must reproduce it rather than
    /// inventing a second.
    AfterSigningBeforeCommit,
    /// After the outbox row is committed, before the first publish.
    ///
    /// The successor must republish the stored bytes and obtain the same event
    /// identifier, not mint a second wrap for the same message.
    AfterCommitBeforePublish,
    /// After a relay acknowledged, before the acknowledgement is recorded.
    ///
    /// The successor republishes something the relay already holds, which must
    /// be harmless rather than a duplicate.
    AfterPublishBeforeAck,
    /// After a request object's bytes are written, before they are synced.
    #[cfg(any(test, feature = "test-support"))]
    AfterRequestWriteBeforeSync,
    /// After a result slot is synced, before it is renamed into `objects`.
    #[cfg(any(test, feature = "test-support"))]
    AfterSlotSyncBeforeRename,
    /// After a result is renamed into `objects`, before the journal refers to it.
    #[cfg(any(test, feature = "test-support"))]
    AfterRenameBeforeReference,
    /// After the result reference is durable, before an application is prepared.
    #[cfg(any(test, feature = "test-support"))]
    AfterResultBeforeApplication,
    /// After F2 commits the application, before the retirement record.
    #[cfg(any(test, feature = "test-support"))]
    AfterF2BeforeRetirement,
    /// After the retirement record, before the request object is unlinked.
    #[cfg(any(test, feature = "test-support"))]
    AfterRetirementBeforeUnlink,
    /// Encrypted nonce and public preparation are durable; neither has been exposed.
    #[cfg(any(test, feature = "test-support"))]
    MusigAfterPrepared,
    /// The complete partial vector exists only in the caller's memory.
    #[cfg(any(test, feature = "test-support"))]
    MusigBeforeSign,
    /// Transcript and partial files are durable; no record names them yet.
    #[cfg(any(test, feature = "test-support"))]
    MusigAfterSignInstall,
    /// The nonce's one use and its result are durable, before release.
    #[cfg(any(test, feature = "test-support"))]
    MusigAfterSigned,
    /// The exact final witness is durable, before publication authority.
    #[cfg(any(test, feature = "test-support"))]
    MusigAfterCompletionSaved,
    /// Completion release is durable, before its final envelope.
    #[cfg(any(test, feature = "test-support"))]
    MusigAfterCompletionRelease,
    /// The final public envelope is durable, before queue reconstruction.
    #[cfg(any(test, feature = "test-support"))]
    MusigAfterPublication,
}

impl Cut {
    /// The environment variable that arms a cut.
    pub const VARIABLE: &'static str = "BITCOIN_MDK_ROUNDTABLE_CUT";

    /// The name this cut is armed by.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedProposerRecorded => "fixed-proposer-recorded",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedProposerPlanSlotSynced => "fixed-proposer-plan-slot-synced",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedProposerPlanStored => "fixed-proposer-plan-stored",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedProposerPlanRecorded => "fixed-proposer-plan-recorded",
            #[cfg(any(test, feature = "test-support"))]
            Self::TallySupplyRetired => "tally-supply-retired",
            #[cfg(any(test, feature = "test-support"))]
            Self::TallyNonceDomainStored => "tally-nonce-domain-stored",
            #[cfg(any(test, feature = "test-support"))]
            Self::TallyNonceDomainRecorded => "tally-nonce-domain-recorded",
            #[cfg(any(test, feature = "test-support"))]
            Self::TallyPrivateEntered => "tally-private-entered",
            #[cfg(any(test, feature = "test-support"))]
            Self::TallyPrivateComputed => "tally-private-computed",
            #[cfg(any(test, feature = "test-support"))]
            Self::TallyPrivateSaved => "tally-private-saved",
            #[cfg(any(test, feature = "test-support"))]
            Self::TallySupplySqlRemoved => "tally-supply-sql-removed",
            #[cfg(any(test, feature = "test-support"))]
            Self::TallyNoticeQueued => "tally-notice-queued",
            #[cfg(any(test, feature = "test-support"))]
            Self::TallyNoticeAccepted => "tally-notice-accepted",
            #[cfg(any(test, feature = "test-support"))]
            Self::TallyNoticeSqlRemoved => "tally-notice-sql-removed",
            #[cfg(any(test, feature = "test-support"))]
            Self::TallyNoticeProofsRemoved => "tally-notice-proofs-removed",
            #[cfg(any(test, feature = "test-support"))]
            Self::TallySupplyCleaned => "tally-supply-cleaned",
            #[cfg(any(test, feature = "test-support"))]
            Self::TallySupplyGenerated => "tally-supply-generated",
            #[cfg(any(test, feature = "test-support"))]
            Self::TallyCheckpointStored => "tally-checkpoint-stored",
            #[cfg(any(test, feature = "test-support"))]
            Self::TallyCheckpointRecorded => "tally-checkpoint-recorded",
            #[cfg(any(test, feature = "test-support"))]
            Self::TallyCheckpointConfirmed => "tally-checkpoint-confirmed",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedRecoveredApproval => "fixed-recovered-approval",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedRecoveredApprovalOriginal => "fixed-recovered-approval-original",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedRecoveredApprovalRecord => "fixed-recovered-approval-record",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedRecoveredPlan => "fixed-recovered-plan",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedRecoveredManifest => "fixed-recovered-manifest",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedRecoveredOriginals => "fixed-recovered-originals",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedRecoveredRecord => "fixed-recovered-record",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedProposerComputed => "fixed-proposer-computed",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedProposerSlotSynced => "fixed-proposer-slot-synced",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedProposerStaged => "fixed-proposer-staged",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedProposerBound => "fixed-proposer-bound",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedProposerSaved => "fixed-proposer-saved",
            #[cfg(any(test, feature = "test-support"))]
            Self::SettlementRecorded => "settlement-recorded",
            #[cfg(any(test, feature = "test-support"))]
            Self::SettlementFilesRemoved => "settlement-files-removed",
            #[cfg(any(test, feature = "test-support"))]
            Self::SettlementSqlDeleted => "settlement-sql-deleted",
            #[cfg(any(test, feature = "test-support"))]
            Self::SettlementCleaned => "settlement-cleaned",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedProposerOriginalsSlotSynced => "fixed-proposer-originals-slot-synced",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedProposerOriginalsStored => "fixed-proposer-originals-stored",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedProposerOriginalsRecorded => "fixed-proposer-originals-recorded",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedProposerReleaseRecorded => "fixed-proposer-release-recorded",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedProposerOriginals => "fixed-proposer-originals",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedProposerReleased => "fixed-proposer-released",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedProposerQueueWritten => "fixed-proposer-queue-written",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedProposerQueueCommitted => "fixed-proposer-queue-committed",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedProposerFragmentQueued => "fixed-proposer-fragment-queued",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedClosureJournal => "fixed-closure-journal",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedClosedSlotsRemoved => "fixed-closed-slots-removed",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedClosedFilesRetired => "fixed-closed-files-retired",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedPublicSqlSettled => "fixed-public-sql-settled",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedPublicWorkSettled => "fixed-public-work-settled",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedDiscardJournal => "fixed-discard-journal",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedDiscardProjection => "fixed-discard-projection",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedSessionManifestSlotSynced => "fixed-session-manifest-slot-synced",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedSessionEvidenceSlotSynced => "fixed-session-evidence-slot-synced",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedSessionManifestInstalled => "fixed-session-manifest-installed",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedSessionEvidenceInstalled => "fixed-session-evidence-installed",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedSessionRootSaved => "fixed-session-root-saved",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedCapacityReserved => "fixed-capacity-reserved",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedCapacityChildAllocated => "fixed-capacity-child-allocated",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedAfterHostClaim => "fixed-after-host-claim",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedAfterNonceClaim => "fixed-after-nonce-claim",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedBeforeApprovalSave => "fixed-before-approval-save",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedApprovalSlotSynced => "fixed-approval-slot-synced",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedApprovalInstalled => "fixed-approval-installed",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedAfterApprovalSaved => "fixed-after-approval-saved",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedPublicationInstalled => "fixed-publication-installed",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedPublicationSaved => "fixed-publication-saved",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedApprovalReleased => "fixed-approval-released",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedApprovalQueued => "fixed-approval-queued",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedWindowCounterCreated => "fixed-window-counter-created",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedWindowGenerationSpent => "fixed-window-generation-spent",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedWindowOpenedRecorded => "fixed-window-opened-recorded",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedWindowOpened => "fixed-window-opened",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedWindowRetireMarked => "fixed-window-retire-marked",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedWindowRetiredRecorded => "fixed-window-retired-recorded",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedWindowMarkerRemoved => "fixed-window-marker-removed",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedWindowCleaned => "fixed-window-cleaned",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedOfferSaved => "fixed-offer-saved",
            #[cfg(any(test, feature = "test-support"))]
            Self::FixedOfferQueued => "fixed-offer-queued",
            #[cfg(any(test, feature = "test-support"))]
            Self::AdmissionStaged => "admission-staged",
            #[cfg(any(test, feature = "test-support"))]
            Self::AdmissionPrepared => "admission-prepared",
            #[cfg(any(test, feature = "test-support"))]
            Self::AdmissionBeforeApplied => "admission-before-applied",
            #[cfg(any(test, feature = "test-support"))]
            Self::AdmissionAfterApplied => "admission-after-applied",
            #[cfg(any(test, feature = "test-support"))]
            Self::CheckpointFiles => "checkpoint-files",
            #[cfg(any(test, feature = "test-support"))]
            Self::CheckpointSql => "checkpoint-sql",
            #[cfg(any(test, feature = "test-support"))]
            Self::CheckpointSelector => "checkpoint-selector",
            #[cfg(any(test, feature = "test-support"))]
            Self::CheckpointRetired => "checkpoint-retired",
            #[cfg(any(test, feature = "test-support"))]
            Self::BeforeInboundCommit => "before-inbound-commit",
            #[cfg(any(test, feature = "test-support"))]
            Self::AfterInboundCommit => "after-inbound-commit",
            #[cfg(any(test, feature = "test-support"))]
            Self::MusigAfterPrepared => "musig-after-prepared",
            #[cfg(any(test, feature = "test-support"))]
            Self::MusigBeforeSign => "musig-before-sign",
            #[cfg(any(test, feature = "test-support"))]
            Self::MusigAfterSignInstall => "musig-after-sign-install",
            #[cfg(any(test, feature = "test-support"))]
            Self::MusigAfterSigned => "musig-after-signed",
            #[cfg(any(test, feature = "test-support"))]
            Self::MusigAfterCompletionSaved => "musig-after-completion-saved",
            #[cfg(any(test, feature = "test-support"))]
            Self::MusigAfterCompletionRelease => "musig-after-completion-release",
            #[cfg(any(test, feature = "test-support"))]
            Self::MusigAfterPublication => "musig-after-publication",
            Self::AfterSigningLatched => "after-signing-latched",
            Self::AfterSigningBeforeCommit => "after-signing-before-commit",
            Self::AfterCommitBeforePublish => "after-commit-before-publish",
            Self::AfterPublishBeforeAck => "after-publish-before-ack",
            #[cfg(any(test, feature = "test-support"))]
            Self::AfterRequestWriteBeforeSync => "after-request-write-before-sync",
            #[cfg(any(test, feature = "test-support"))]
            Self::AfterSlotSyncBeforeRename => "after-slot-sync-before-rename",
            #[cfg(any(test, feature = "test-support"))]
            Self::AfterRenameBeforeReference => "after-rename-before-reference",
            #[cfg(any(test, feature = "test-support"))]
            Self::AfterResultBeforeApplication => "after-result-before-application",
            #[cfg(any(test, feature = "test-support"))]
            Self::AfterF2BeforeRetirement => "after-f2-before-retirement",
            #[cfg(any(test, feature = "test-support"))]
            Self::AfterRetirementBeforeUnlink => "after-retirement-before-unlink",
        }
    }

    /// Die here, if this cut is the one armed.
    ///
    /// Aborts rather than unwinding: a panic runs destructors, and a destructor
    /// that flushes or closes cleanly is precisely what a crash does not do. The
    /// point is to leave the store exactly as a power cut would.
    pub fn reached(self) {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(index) = match self {
            Self::TallyPrivateEntered => Some(0),
            Self::TallyPrivateComputed => Some(1),
            Self::TallyPrivateSaved => Some(2),
            _ => None,
        } {
            TALLY_PRIVATE_HITS[index].fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        if std::env::var(Self::VARIABLE).is_ok_and(|armed| armed == self.name()) {
            // A private act may consume several windows. The process harness
            // must be able to die after the second claim as well as the first.
            #[cfg(any(test, feature = "test-support"))]
            if let Ok(target) = std::env::var("BITCOIN_MDK_ROUNDTABLE_CUT_HIT") {
                std::thread_local! {
                    static HITS: std::cell::RefCell<std::collections::BTreeMap<Cut, u32>> =
                        const { std::cell::RefCell::new(std::collections::BTreeMap::new()) };
                }
                let hit = HITS.with(|hits| {
                    let mut hits = hits.borrow_mut();
                    let value = hits.entry(self).or_default();
                    *value += 1;
                    *value
                });
                if target.parse::<u32>().expect("positive crash occurrence") != hit {
                    return;
                }
            }
            #[cfg(any(test, feature = "test-support"))]
            eprintln!(
                "Roundtable crash boundary: cut={} pid={} private={:?}",
                self.name(),
                std::process::id(),
                tally_private_hits()
            );
            #[cfg(all(any(test, feature = "test-support"), not(target_arch = "wasm32")))]
            if matches!(
                self,
                Self::TallySupplyRetired
                    | Self::TallyNonceDomainStored
                    | Self::TallyNonceDomainRecorded
                    | Self::TallyPrivateEntered
                    | Self::TallyPrivateComputed
                    | Self::TallyPrivateSaved
                    | Self::TallySupplySqlRemoved
                    | Self::TallyNoticeQueued
                    | Self::TallyNoticeAccepted
                    | Self::TallyNoticeSqlRemoved
                    | Self::TallyNoticeProofsRemoved
                    | Self::TallySupplyCleaned
                    | Self::TallySupplyGenerated
                    | Self::TallyCheckpointStored
                    | Self::TallyCheckpointRecorded
                    | Self::TallyCheckpointConfirmed
                    | Self::CheckpointFiles
                    | Self::CheckpointSql
                    | Self::CheckpointSelector
                    | Self::CheckpointRetired
                    | Self::AdmissionStaged
                    | Self::AdmissionPrepared
                    | Self::AdmissionBeforeApplied
                    | Self::AdmissionAfterApplied
            ) && rustix::process::kill_process(
                rustix::process::getpid(),
                rustix::process::Signal::KILL,
            )
            .is_ok()
            {
                // Signal delivery can race a following abort on macOS.
                // Wait for the requested non-catchable death without
                // unwinding or running any store cleanup.
                loop {
                    std::thread::park();
                }
            }
            std::process::abort();
        }
    }
}
