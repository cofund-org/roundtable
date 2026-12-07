//! Durable exact-transaction authority and bounded proposal projections.
//!
//! Cryptographic record verification belongs to Member/the authenticated pump.
//! This module only accepts their extracted facts, pins immutable local terms,
//! and makes decisions atomic with the protected journal and inbound progress.
use bitcoin::{OutPoint, Txid};
use serde::{Deserialize, Serialize};

/// Hard bound for a single native proposal page.
pub const MAX_PROPOSAL_PAGE: usize = 64;
/// Default native proposal page size.
pub const DEFAULT_PROPOSAL_PAGE: usize = 32;
/// Per-table bound on unknown passive lifecycle records.
pub const MAX_ORPHAN_RECORDS: usize = 256;
/// Per-table byte budget for passive lifecycle records.
pub const MAX_ORPHAN_BYTES: usize = 1_048_576;
/// Per-member passive lifecycle record bound.
pub const MAX_ORPHANS_PER_SIGNER: usize = 32;
/// Maximum passive retention measured from first receipt.
pub const ORPHAN_LIFETIME_SECONDS: u64 = 60 * 86_400;

pub use roundtable_core::store::proposals::{
    DeclineProof, ExactAuthorization, OriginTerms, PreparationAssociation, ProposalLifecycle,
};

/// Applied in the same F3 transaction as seen/cursor/verified PSBT evidence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProposalControlUpdate {
    /// A verified modern PSBT in this same retained batch carries these exact origin terms.
    pub origin_carried: bool,
    /// Exact unsigned Bitcoin transaction identifier.
    pub txid: Txid,
    /// Verified immutable origin stamp, when available.
    pub origin: Option<OriginTerms>,
    /// Authenticated original proposer seat.
    pub origin_slot: u8,
    /// At most one verified final decline per member seat.
    pub declines: Vec<DeclineProof>,
    /// Current trusted caller wall time in Unix seconds.
    pub now: u64,
    /// Table policy verified by the Member; closure requires n-m+1 declines.
    pub members: u8,
    /// Required number of complete member contributions.
    pub threshold: u8,
    /// This device's verified member seat.
    pub my_slot: u8,
    /// Present only for a lifecycle-control envelope, never a PSBT envelope.
    pub artifact: Option<super::orderings::RetainedArtifact>,
}
/// Verified passive control awaiting its transaction baseline.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StagedProposalControl {
    /// Independently authenticated transaction attestation.
    Origin {
        /// Authenticated proposer seat.
        slot: u8,
        /// Independently verified immutable origin terms.
        terms: OriginTerms,
    },
    /// Independently authenticated member refusal.
    Decline(DeclineProof),
}

/// Facts derived from a verified baseline/signature merge, never peer counters.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MotionIndexUpdate {
    /// Exact unsigned Bitcoin transaction identifier.
    pub txid: Txid,
    /// Verified original transaction inputs for overlap indexing.
    pub inputs: Vec<OutPoint>,
    /// Verified external recipient amount in satoshis.
    pub amount_sat: Option<u64>,
    /// Verified recipient address for display and search.
    pub recipient: Option<String>,
    /// Verified complete member contribution count.
    pub signatures: u32,
    /// Required number of complete member contributions.
    pub threshold: u32,
    /// Whether any verified signature from this member has been observed.
    pub own_cells: bool,
    /// Whether this member contributed on every original input.
    pub own_complete: bool,
    /// Whether verified threshold completion has ever been observed.
    pub quorum_complete: bool,
    /// Whether complete verified payment details can be displayed.
    pub details_available: bool,
    /// Bounded profile-owned verified display facts; never signing authority.
    pub summary: Option<Vec<u8>>,
    /// Only a verified own-key signature may supply recovered authorization.
    pub recovered_authorization: Option<ExactAuthorization>,
}

/// Bounded native projection predicates.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Default)]
pub enum MotionFilter {
    #[default]
    /// All retained proposal history.
    All,
    /// Currently visible actionable proposals.
    Active,
    /// Current proposals shown in this device's ordinary collection.
    DisplayActive,
    /// Incomplete proposals requiring a new local review.
    NeedsReview,
    /// Union of review and explicit resume attention.
    NeedsAttention,
    /// Review and resume attention excluding locally hidden proposals.
    DisplayNeedsAttention,
    /// Current threshold-complete proposals eligible for automatic dispatch.
    DispatchReady,
    /// Open candidates plus historical authorizations whose signatures remain usable.
    OverlapRisk,
    /// Proposals hidden only from this device's ordinary collection.
    Dismissed,
    /// Metadata awaiting independently verified backfill.
    Dirty,
}

/// Stable keyset request for compact proposal history.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MotionPageRequest {
    /// Exclusive stable keyset cursor; zero starts the first page.
    pub after_sequence: u64,
    /// Maximum returned rows, bounded by MAX_PROPOSAL_PAGE.
    pub limit: usize,
    /// Native lifecycle and attention predicate.
    pub filter: MotionFilter,
    /// Optional bounded literal transaction or recipient search.
    pub search: Option<String>,
}
impl Default for MotionPageRequest {
    fn default() -> Self {
        Self {
            after_sequence: 0,
            limit: DEFAULT_PROPOSAL_PAGE,
            filter: MotionFilter::All,
            search: None,
        }
    }
}

/// Compact verified proposal facts without loading the PSBT.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MotionSummary {
    /// Exact unsigned Bitcoin transaction identifier.
    pub txid: Txid,
    /// Stable local ordering key assigned on first admission.
    pub first_seen_sequence: u64,
    /// Current compact projection revision.
    pub revision: u64,
    /// Monotone local preparation incarnation, preserved across disposal.
    pub incarnation: u64,
    /// Original proposer seat, present only after authentication.
    pub proposer_slot: Option<u8>,
    /// Verified external recipient amount in satoshis.
    pub amount_sat: Option<u64>,
    /// Verified recipient address for display and search.
    pub recipient: Option<String>,
    /// Verified complete member contribution count.
    pub signatures: u32,
    /// Required number of complete member contributions.
    pub threshold: u32,
    /// Whether any verified signature from this member has been observed.
    pub own_cells: bool,
    /// Whether this member contributed on every original input.
    pub own_complete: bool,
    /// Whether verified threshold completion has ever been observed.
    pub quorum_complete: bool,
    /// Whether complete verified payment details can be displayed.
    pub details_available: bool,
    /// Whether compact metadata requires bounded verification backfill.
    pub dirty: bool,
    /// Bounded independently verified payment details, never signing authority.
    pub summary: Option<Vec<u8>>,
}
/// One bounded page of proposal metadata.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MotionPage {
    /// Bounded compact proposal rows.
    pub items: Vec<MotionSummary>,
    /// Exclusive cursor for the next page, absent at the end.
    pub next_sequence: Option<u64>,
}
/// A bounded window with navigation in both directions. Rows retain their
/// stable ascending sequence even when fetched before an anchor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MotionWindow {
    /// At most the requested number of compact rows.
    pub items: Vec<MotionSummary>,
    /// More matching rows exist before the first returned row.
    pub has_previous: bool,
    /// More matching rows exist after the last returned row.
    pub has_next: bool,
}
/// Compact aggregate counts for the table projection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProposalCounts {
    /// Number of retained admitted proposals.
    pub total: u64,
    /// Number of currently actionable proposals.
    pub active: u64,
    /// Actionable incomplete proposals needing this member's review.
    pub needs_review: u64,
    /// Visible proposals requiring explicit resumption.
    pub needs_resume: u64,
    /// Distinct union of proposals needing review or resumption.
    pub needs_attention: u64,
    /// Authored incomplete proposals occupying local admission quota.
    pub local_pending: u64,
}

/// Why ordinary proposal participation has terminated.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ClosureCause {
    /// Enough authenticated final declines prevent quorum.
    Declines,
}
/// One durable deduplicated closure notice.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClosureNotice {
    /// Monotone closure-notice sequence.
    pub sequence: u64,
    /// Exact unsigned Bitcoin transaction identifier.
    pub txid: Txid,
    /// Terminal lifecycle cause for this notice.
    pub cause: ClosureCause,
}
/// Bounded closure notices and their acknowledgement high water.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClosureNoticeSummary {
    /// Count of closure notices newer than the durable acknowledgement.
    pub total_unacknowledged: u64,
    /// Greatest notice sequence covered by this snapshot.
    pub high_water: u64,
    /// At most eight most recent unacknowledged closure notices.
    pub recent: Vec<ClosureNotice>,
}

/// Compact independently replayable authority facts. At most one proof per frame.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) enum LifecycleJournal {
    PreparationIntent(PreparationAssociation),
    Origin {
        txid: [u8; 32],
        /// Immutable verified transaction attestation.
        terms: OriginTerms,
    },
    Decline {
        txid: [u8; 32],
        decline: DeclineProof,
        local: bool,
        operation_id: Option<[u8; 32]>,
    },
    Closure {
        txid: [u8; 32],
        cause: ClosureCause,
    },
    /// New closures pin the exact notice decision before the SQL projection.
    /// A replay never re-evaluates visibility or allocates a different notice ID.
    ClosureRecorded {
        txid: [u8; 32],
        cause: ClosureCause,
        notice: Option<u64>,
    },
    DispatchPause {
        txid: [u8; 32],
        generation: u64,
        paused: bool,
        anchor: [u8; 32],
    },
    Discard {
        txid: [u8; 32],
        incarnation: u64,
    },
    Quorum {
        txid: [u8; 32],
    },
    Observed {
        txid: [u8; 32],
    },
    BroadcastAttempt {
        txid: [u8; 32],
        at: u64,
    },
    ResumeOperation {
        operation_id: [u8; 32],
        txid: [u8; 32],
        pause_generation: u64,
        review_commitment: [u8; 32],
    },
    NoticeAcknowledged {
        high_water: u64,
    },
    /// D9: this device stops working on an approved payment nobody finished.
    /// It frees the payment's place and stops delivery; it sends nothing.
    LocalStop {
        txid: [u8; 32],
    },
}

impl LifecycleJournal {
    /// The payment a lifecycle record writes to; `None` for table-wide facts.
    pub(crate) fn txid(&self) -> Option<[u8; 32]> {
        match self {
            Self::PreparationIntent(association) => Some(association.txid),
            Self::Origin { txid, .. }
            | Self::Decline { txid, .. }
            | Self::Closure { txid, .. }
            | Self::ClosureRecorded { txid, .. }
            | Self::DispatchPause { txid, .. }
            | Self::Discard { txid, .. }
            | Self::Quorum { txid }
            | Self::Observed { txid }
            | Self::BroadcastAttempt { txid, .. }
            | Self::ResumeOperation { txid, .. }
            | Self::LocalStop { txid } => Some(*txid),
            Self::NoticeAcknowledged { .. } => None,
        }
    }
}

/// Why a settled payment stopped mattering.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SettledOutcome {
    /// This payment is the spend at release depth.
    Completed,
    /// Another transaction spent at least one input at release depth.
    Conflicted,
    /// Declines closed it, and later one of its inputs was spent at depth.
    ClosedThenSpent,
}

/// A payment reduced to local history once a spend of any of its inputs
/// reached the release depth (S17). Presentation only: it grants nothing, and
/// no message about the payment is accepted any more.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SettledPayment {
    /// Exact unsigned Bitcoin transaction identifier.
    pub txid: Txid,
    /// Why it settled.
    pub outcome: SettledOutcome,
    /// The confirmed spender, when it is not this payment.
    pub spender: Option<Txid>,
    /// Display proposer seat, when known.
    pub proposer_slot: Option<u8>,
    /// Seats this device verified as committing to the payment.
    pub approvers: u32,
    /// Seats whose verified final declines this device held.
    pub decliners: u32,
    /// This device gave real consent.
    pub approved_here: bool,
    /// Bounded retained memo.
    pub memo: String,
    /// Verified recipient amount, when it was known.
    pub amount_sat: Option<u64>,
    /// Verified recipient, when it was known.
    pub recipient: Option<String>,
    /// Stable ordering key the payment had while it was live.
    pub first_seen_sequence: u64,
    /// Earliest local retention time of an original, if any.
    pub first_seen_at: Option<u64>,
    /// Latest durable broadcast attempt, if any.
    pub broadcast_at: Option<u64>,
    /// Local time the settlement was recorded.
    pub settled_at: u64,
}

impl SettledPayment {
    pub(crate) fn from_history(txid: Txid, history: &super::settlement::History) -> Self {
        use super::settlement::Outcome;
        use bitcoin::hashes::Hash as _;
        Self {
            txid,
            outcome: match history.outcome {
                Outcome::Completed => SettledOutcome::Completed,
                Outcome::Conflicted => SettledOutcome::Conflicted,
                Outcome::ClosedThenSpent => SettledOutcome::ClosedThenSpent,
            },
            spender: history.spender.map(Txid::from_byte_array),
            proposer_slot: history.proposer,
            approvers: history.approvers,
            decliners: history.decliners,
            approved_here: history.approved_here,
            memo: history.memo.clone(),
            amount_sat: history.amount_sat,
            recipient: history.recipient.clone(),
            first_seen_sequence: history.first_seen_sequence,
            first_seen_at: history.first_seen_at,
            broadcast_at: history.broadcast_at,
            settled_at: history.settled_at,
        }
    }
}

pub(crate) const PREPARATION_SCHEMA: &str = "
";

pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS proposal_state (
 txid BLOB PRIMARY KEY NOT NULL CHECK(length(txid)=32),
 sequence INTEGER NOT NULL UNIQUE CHECK(sequence>0),
 incarnation INTEGER NOT NULL DEFAULT 1 CHECK(incarnation>0),
 generation INTEGER NOT NULL DEFAULT 1 CHECK(generation>0),
 control_generation INTEGER NOT NULL DEFAULT 0,
 revision INTEGER NOT NULL DEFAULT 1 CHECK(revision>0),
 origin BLOB, terms_id BLOB, header_digest BLOB,
 local_declined INTEGER NOT NULL DEFAULT 0, closed_declines INTEGER NOT NULL DEFAULT 0,
 local_stopped INTEGER NOT NULL DEFAULT 0,
 discarded INTEGER NOT NULL DEFAULT 0,
 dispatch_paused INTEGER NOT NULL DEFAULT 0, pause_generation INTEGER NOT NULL DEFAULT 0,
 pause_anchor BLOB, quorum_complete INTEGER NOT NULL DEFAULT 0,
 own_cells INTEGER NOT NULL DEFAULT 0, own_complete INTEGER NOT NULL DEFAULT 0,
 observed_broadcast INTEGER NOT NULL DEFAULT 0, broadcast_attempted INTEGER NOT NULL DEFAULT 0, locally_live INTEGER NOT NULL DEFAULT 0,
 peer_adopted INTEGER NOT NULL DEFAULT 0, dirty INTEGER NOT NULL DEFAULT 1,
 fixed_planning_due INTEGER NOT NULL DEFAULT 0 CHECK(fixed_planning_due IN (0,1)),
 amount_sat INTEGER, recipient TEXT, signatures INTEGER NOT NULL DEFAULT 0,
 threshold INTEGER NOT NULL DEFAULT 0, details_available INTEGER NOT NULL DEFAULT 0,
 summary BLOB CHECK(length(summary)<=4096),
 chain_suppressed INTEGER NOT NULL DEFAULT 0,
 chain_confirmed_conflict INTEGER NOT NULL DEFAULT 0, chain_own_present INTEGER NOT NULL DEFAULT 0,
 dismissed INTEGER NOT NULL DEFAULT 0 CHECK(dismissed IN (0,1)),
 dismissed_revision INTEGER NOT NULL DEFAULT 0 CHECK(dismissed_revision>=0),
 activity_revision INTEGER NOT NULL DEFAULT 0 CHECK(activity_revision>=0),
 is_transaction INTEGER NOT NULL DEFAULT 0 CHECK(is_transaction IN (0,1))
) STRICT;
CREATE INDEX IF NOT EXISTS proposal_visibility ON proposal_state(discarded,closed_declines,chain_suppressed,chain_own_present,local_declined,own_complete,quorum_complete,dispatch_paused,txid);
CREATE INDEX IF NOT EXISTS proposal_local_authorship ON motions(proposer_slot,txid);
CREATE INDEX IF NOT EXISTS proposal_dirty ON proposal_state(sequence) WHERE dirty=1;
CREATE INDEX IF NOT EXISTS proposal_fixed_planning ON proposal_state(txid) WHERE fixed_planning_due=1;
CREATE TABLE IF NOT EXISTS proposal_inputs (
 txid BLOB NOT NULL REFERENCES motions(txid), outpoint BLOB NOT NULL CHECK(length(outpoint)=36),
 PRIMARY KEY(txid,outpoint)
) STRICT;
CREATE INDEX IF NOT EXISTS proposal_input_owners ON proposal_inputs(outpoint,txid);
CREATE TABLE IF NOT EXISTS proposal_declines (
 txid BLOB NOT NULL, slot INTEGER NOT NULL CHECK(slot BETWEEN 0 AND 19),
 proof BLOB NOT NULL CHECK(length(proof)<=512), local INTEGER NOT NULL DEFAULT 0,
 observed_on_relay INTEGER NOT NULL DEFAULT 0,
 operation_id BLOB, PRIMARY KEY(txid,slot)
) STRICT;
CREATE TABLE IF NOT EXISTS proposal_notices (
 sequence INTEGER PRIMARY KEY AUTOINCREMENT, txid BLOB NOT NULL UNIQUE,
 cause INTEGER NOT NULL CHECK(cause=0)
) STRICT;
CREATE TABLE IF NOT EXISTS proposal_policy (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1), notices_ack INTEGER NOT NULL DEFAULT 0
) STRICT;
INSERT OR IGNORE INTO proposal_policy(singleton) VALUES(1);
CREATE TABLE IF NOT EXISTS proposal_orphans (
 txid BLOB NOT NULL, slot INTEGER NOT NULL CHECK(slot BETWEEN 0 AND 19), kind INTEGER NOT NULL CHECK(kind IN (0,1)),
 proof BLOB NOT NULL CHECK(length(proof)<=512), terms_id BLOB, header_digest BLOB,
 first_received INTEGER NOT NULL, PRIMARY KEY(txid,slot,kind)
) STRICT;
CREATE INDEX IF NOT EXISTS proposal_orphan_age ON proposal_orphans(first_received);
CREATE TABLE IF NOT EXISTS proposal_control_artifacts (
 logical_id BLOB PRIMARY KEY CHECK(length(logical_id)=32), txid BLOB NOT NULL,
 author BLOB NOT NULL, seal_json BLOB NOT NULL CHECK(length(seal_json)<=65536),
 local_decline_present INTEGER NOT NULL DEFAULT 0,
 semantic_revision INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE TABLE IF NOT EXISTS proposal_publications (
 event_id BLOB PRIMARY KEY CHECK(length(event_id)=32), txid BLOB NOT NULL,
 is_control INTEGER NOT NULL CHECK(is_control IN (0,1)), retired INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE INDEX IF NOT EXISTS proposal_outbox_rows ON outbox(txid,event_id,created_at,relay_ok_mask);
CREATE INDEX IF NOT EXISTS proposal_publications_txid ON proposal_publications(txid,event_id);
CREATE TABLE IF NOT EXISTS proposal_decline_delivery (
 txid BLOB NOT NULL, slot INTEGER NOT NULL, event_id BLOB, PRIMARY KEY(txid,slot)
) STRICT;
CREATE UNIQUE INDEX IF NOT EXISTS proposal_decline_operations ON proposal_declines(operation_id) WHERE operation_id IS NOT NULL;
CREATE TRIGGER IF NOT EXISTS proposal_insert AFTER INSERT ON motions BEGIN
 INSERT OR IGNORE INTO proposal_state(txid,sequence) VALUES(NEW.txid,(SELECT COALESCE(MAX(sequence),0)+1 FROM proposal_state));
 UPDATE proposal_state SET incarnation=incarnation+discarded,discarded=0,dirty=1,
   peer_adopted=MAX(peer_adopted,NEW.first_seen_from='peer'),locally_live=MAX(locally_live,NEW.first_seen_from='mine')
   WHERE txid=NEW.txid;
END;
CREATE TRIGGER IF NOT EXISTS proposal_update AFTER UPDATE OF psbt ON motions BEGIN
 UPDATE proposal_state SET dirty=1,revision=revision+1 WHERE txid=NEW.txid AND OLD.psbt<>NEW.psbt;
END;
";

/// Compact scheduling summary for bounded table-plane courier residency.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProposalOutboxStatus {
    /// Non-blocked outstanding original event/relay attempts.
    pub pending_publications: u64,
    /// Blocked original event/relay attempts.
    pub blocked_publications: u64,
    /// Non-blocked outstanding maintenance event/relay attempts before their service deadline.
    pub pending_maintenance: u64,
    /// Blocked maintenance event/relay attempts before their service deadline.
    pub blocked_maintenance: u64,
    /// All persisted table-plane obligations, including dormant ones.
    pub owed: u64,
    /// Eligible nonresident rows whose next attempt is due now.
    pub due: u64,
    /// Earliest eligible nonresident retry time, absent when no work can run.
    pub next_due: Option<u64>,
}
