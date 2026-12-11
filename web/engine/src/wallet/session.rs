//! Browser wallet commands and public observations for the local coordinator.
//! Chain acquisition runs outside the member lock. The worker retains review
//! objects locally and exchanges typed messages with the page.

// Bind the existing FFI names directly to shared Rust observation values.
pub use roundtable::app::observations::ApprovalReceipt as BrowserTableApprovalReceipt;
pub use roundtable::app::observations::BackendHealth as BrowserTableBackendHealth;
pub use roundtable::app::observations::DeliveryPhase as BrowserTableDeliveryPhase;
pub use roundtable::app::observations::DeliveryProgress as BrowserTableDeliveryProgress;
pub use roundtable::app::observations::Execution as BrowserTableExecution;
pub use roundtable::app::observations::FormationFailure as BrowserTableFormationFailure;
pub use roundtable::app::observations::FormationIncompatibility as BrowserTableFormationIncompatibility;
pub use roundtable::app::observations::FormationProgress as BrowserTableFormationProgress;
pub use roundtable::app::observations::FormationStage as BrowserTableFormationStage;
pub use roundtable::app::observations::FrostBackupState as BrowserTableFrostBackupState;
pub use roundtable::app::observations::FrostFormationProgress as BrowserTableFrostFormationProgress;
pub use roundtable::app::observations::FrostFormationStage as BrowserTableFrostFormationStage;
pub use roundtable::app::observations::FrostStatus as BrowserTableFrostStatus;
pub use roundtable::app::observations::LocalReceipt as BrowserTableLocalReceipt;
pub use roundtable::app::observations::LocalReceiptStatus as BrowserTableLocalReceiptStatus;
pub use roundtable::app::observations::Maintenance as BrowserTableMaintenance;
pub use roundtable::app::observations::MaintenanceOutcome as BrowserTableMaintenanceOutcome;
pub use roundtable::app::observations::MaintenanceReceipt as BrowserTableMaintenanceReceipt;
pub use roundtable::app::observations::MemberBitcoinKey as BrowserTableMemberBitcoinKey;
pub use roundtable::app::observations::MemberSeat as BrowserTableMemberSeat;
pub use roundtable::app::observations::Motion as BrowserTableMotion;
pub use roundtable::app::observations::MotionPhase as BrowserTableMotionPhase;
pub use roundtable::app::observations::Musig2Status as BrowserTableMusig2Status;
pub use roundtable::app::observations::Payment as BrowserTablePayment;
pub use roundtable::app::observations::PaymentDetails as BrowserTablePaymentDetails;
pub use roundtable::app::observations::Phase as BrowserTablePhase;
pub use roundtable::app::observations::Snapshot as BrowserTableSnapshot;
pub use roundtable::app::observations::WalletKind as BrowserTableWalletKind;
pub use roundtable::app::observations::Work as BrowserTableWork;

use crate::wallet::os::fs::{File, OpenOptions};
use crate::wallet::os::unix::{MetadataExt, OpenOptionsExt, PermissionsExt};
use roundtable::clock::{Instant, SystemTime, UNIX_EPOCH};
use roundtable::elapsed::{
    Deadline as NativeDeadline, Instant as NativeInstant, Observation as NativeObservation,
};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use crate::wallet::os::rfs;

use bdk_wallet::bitcoin::bip32::{DerivationPath, Fingerprint, Xpriv};
use bdk_wallet::bitcoin::hashes::{hmac, sha256, Hash, HashEngine};
use bdk_wallet::bitcoin::secp256k1::{Secp256k1, SecretKey};
use bdk_wallet::bitcoin::{self, Address, Amount, OutPoint, Transaction, Txid};
use bdk_wallet::KeychainKind;
use electrum_client::{self, ElectrumApi};

use roundtable::app::{
    self, Command as AppCommand, CommandFailure as AppCommandFailure,
    CommandFailureReason as AppCommandFailureReason, CommandInvocation as AppCommandInvocation,
    CommandOutcome as AppCommandOutcome, CommandStatus as AppCommandStatus,
};
use roundtable::socket::seams::Clock;
use roundtable::table::formation::Wave;
use roundtable::table::invitation::validate_table_name;
use roundtable::table::member::ReviewedPayment;
use roundtable::table::member::{AccountKey, Identity, Invitation, Member, RelaySets};
use roundtable::table::member_name::validate_member_name;
use roundtable::table::negotiation::{
    public_key, Choice, KeyBinding, Minimums, Participant, Setup, Wire,
};

use roundtable::table::seams::{
    BroadcastOutcome, ChainSnapshot, ChainView, InputChainObservation, ResolvedInput, StoreLayout,
    WalletView,
};
use roundtable_core::spend_verification::script::wsh::RangedP2wsh;
use roundtable_core::spend_verification::script::{Keychain, PaymentReview};
use zeroize::Zeroizing;

use crate::wallet::{
    BrowserError, BrowserNetwork, BrowserPublicDescriptors, BrowserWallet, WalletMaterial,
};

mod decision_store;
mod table_home;
pub use table_home::{browser_table_recognize_table_home, BrowserTableTableHome};
mod command_outcomes;
mod command_store;
mod payment_chain;
mod preparation;
pub use command_outcomes::*;
mod relay_delivery;
mod relay_execution;
mod relay_wake;

mod tally_chain;

mod tally_storage;
mod wallet_freshness;
use wallet_freshness::WalletFreshnessExt;
mod storage_wait;
use storage_wait::{Settle, StorageWait};
mod screen_projection;
mod wallet_open;
mod wallet_scan;
pub use screen_projection::BrowserTableScreenProjection;
mod proposal_queries;
pub use proposal_queries::BrowserTableProposalQueryResult;

mod opening_handoff;
mod proposal_open;
pub use proposal_open::BrowserTableProposalOpening;
pub mod app_worker;
mod archive_jobs;
mod local_actions;
pub use archive_jobs::*;
pub use local_actions::{
    BrowserTableLocalAction, BrowserTableLocalActionJob, BrowserTableLocalActionResult,
};
mod relay_jobs;
pub use relay_jobs::BrowserTableRelayJob;
mod wallet_jobs;
pub use wallet_jobs::BrowserTableWalletJob;

mod nonce_marker;
pub use nonce_marker::*;
pub use wallet_freshness::{BrowserTableWalletFreshness, BrowserTableWalletSyncState};

mod file_kind;

mod creation;
mod frost;
mod p2mr_wallet;
pub use p2mr_wallet::{
    BrowserTableP2mrCoin, BrowserTableP2mrPayee, BrowserTableP2mrProposal,
    BrowserTableP2mrTransaction, BrowserTableP2mrWallet,
};

mod opening;

#[cfg(all(any(test, debug_assertions), feature = "owned-network-qualification"))]
mod phase_cost;
mod recovery;
mod restore;
pub use creation::BrowserTableCreateJob;
pub use opening::BrowserTableOpenJob;
pub use restore::{browser_recovery_wallet_id, BrowserTableRestoreJob, BrowserTableRestoreOutcome};

mod seeded_custody;
pub use seeded_custody::{
    browser_table_mint_software_custody, browser_table_software_custody_from_words,
};
mod developer_log;
mod invitation_opening;
mod invitations;
pub use invitation_opening::BrowserTableInvitationOpenJob;
mod proposals;

mod session_retirement;
/// Finish retired sessions' saved writes: the browser host's step
/// (`crate::wallet::browser_host::tick`); natively the registry's thread does it.

pub(crate) fn finish_retired_sessions() {
    session_retirement::finish_retired();
}
/// Write queued developer-log records: the browser host's step
/// (`crate::wallet::browser_host::tick`); natively a writer thread does it.

pub(crate) fn drain_developer_logs() {
    developer_log::drain_journals();
}
mod tally_status;
pub use tally_status::*;
mod relay_diagnostics;
mod wallet_activity;
pub use developer_log::*;
pub use invitations::*;
pub use proposals::*;
pub use wallet_activity::BrowserTableWalletTransaction;

const CUSTODY_BYTES: usize = 96;
const METADATA_FILE: &str = "member-context.v3";
use roundtable::app::files as app_files;
const MAX_ATTACHMENT_BYTES: usize = app_files::MAX_ATTACHMENT_BYTES;

const MAX_CONTEXT_BYTES: usize = 512 * 1024;
const CHAIN_AUTHORITY_MAX_AGE: Duration = Duration::from_secs(30);
// Display facts span the normal 30-second poll. Signing still requires a
// dedicated preflight; thirty seconds covers Electrum round-trips and a
// concurrent driveRelay turn that holds the session lock.
const CHAIN_DISPLAY_MAX_AGE: Duration = Duration::from_secs(45);

fn check_preflight_current(
    epoch: &crate::wallet::electrum_transport::EvidenceEpoch,
    deadline: NativeDeadline,
) -> Result<(), BrowserError> {
    if deadline.remaining().is_err() {
        return Err(crate::wallet::network_runtime::ExecutionError::Deadline.into());
    }
    if !epoch.is_current() {
        return Err(BrowserError::Execution {
            status: crate::wallet::BrowserExecutionStatus::NeedsReconcile,
            details: "Bitcoin evidence was invalidated before command invocation".into(),
        });
    }
    Ok(())
}

fn musig2_status_projection(
    s: roundtable::table::member::Musig2Status,
) -> BrowserTableMusig2Status {
    BrowserTableMusig2Status {
        state: s.state.code().to_owned(),
        approved: s.approved,
        prepared: s.prepared,
        signature_saved: s.signature_saved,
        signature_queued: s.signature_queued,
        signature_accepted: s.signature_accepted,
    }
}

fn member_bitcoin_key(
    candidate: Option<&roundtable::table::negotiation::Configuration>,
    slot: u8,
    seal: Option<bitcoin::secp256k1::XOnlyPublicKey>,
) -> Option<BrowserTableMemberBitcoinKey> {
    use roundtable::table::negotiation::KeyBinding;
    let candidate = candidate?;
    let (claim, key) = candidate.members.get(usize::from(slot))?;
    // Display names and Bitcoin keys must describe the same authenticated seat.
    if claim.seat != slot || seal.map(|key| key.serialize()) != Some(claim.coordination) {
        return None;
    }
    let candidate_id = hex(&candidate.id());
    Some(match key {
        KeyBinding::Hd {
            xpub,
            fingerprint,
            origin,
        } => BrowserTableMemberBitcoinKey::Hd {
            candidate_id,
            public_key: xpub.public_key.to_string(),
            extended_public_key: xpub.to_string(),
            master_fingerprint: fingerprint.to_string(),
            derivation_path: if origin.is_empty() {
                "m".to_owned()
            } else {
                format!("m/{origin}")
            },
        },
        KeyBinding::Frost { root, share, .. } => BrowserTableMemberBitcoinKey::Frost {
            candidate_id,
            public_share: share.to_string(),
            group_public_key: root.to_string(),
        },
        KeyBinding::P2mr {
            device,
            static_key,
            identity_key,
            ..
        } => BrowserTableMemberBitcoinKey::PostQuantum {
            candidate_id,
            device_id: hex(device),
            static_key_fingerprint: p2mr_key_fingerprint(static_key),
            identity_key_fingerprint: p2mr_key_fingerprint(identity_key),
        },
    })
}

/// A Post-quantum key's fingerprint: the first 8 bytes of the SHA-256 of the 49-byte key.
fn p2mr_key_fingerprint(key: &[u8; 49]) -> String {
    hex(&sha256::Hash::hash(key).to_byte_array()[..8])
}

/// Exact native review capability retained until an explicit human approval.

pub struct BrowserTableReview {
    review: Reviewed,
    facts: BrowserTablePayment,
    detail: BrowserTableProposalDetail,
}

/// What a review holds: a BDK table's exact reviewed payment, or a Post-quantum proposal,
/// which the coordinator reviews again from its own P2MR database at approval.
enum Reviewed {
    Payment(ReviewedPayment),
    PostQuantum {
        txid: Txid,
        /// The SHA-256 of the stored proposal: the consent the coordinator journals.
        commitment: [u8; 32],
    },
}

impl Reviewed {
    fn txid(&self) -> Txid {
        match self {
            Self::Payment(review) => review.txid(),
            Self::PostQuantum { txid, .. } => *txid,
        }
    }

    /// The BDK review; a Post-quantum proposal has none.
    fn payment(&self) -> Result<&ReviewedPayment, BrowserError> {
        match self {
            Self::Payment(review) => Ok(review),
            Self::PostQuantum { .. } => {
                Err(invalid("a Post-quantum proposal has no BDK review"))
            }
        }
    }

    /// A Post-quantum proposal's txid; `None` for a BDK review.
    fn post_quantum(&self) -> Option<Txid> {
        match self {
            Self::Payment(_) => None,
            Self::PostQuantum { txid, .. } => Some(*txid),
        }
    }
}

impl BrowserTableReview {
    /// Read immutable public facts without inspecting transaction bytes.
    #[must_use]
    pub fn payment(&self) -> BrowserTablePayment {
        self.facts.clone()
    }
    pub fn detail(&self) -> BrowserTableProposalDetail {
        self.detail.clone()
    }
}

/// Whether this native artifact creates Tally research-preview signing profiles.

pub fn browser_table_tally_preview() -> bool {
    true
}

/// Whether this native artifact contains the experimental FROST route.

pub fn browser_table_frost_available() -> bool {
    true
}

#[derive(Clone)]
struct SessionContext {
    identity: Identity,
    relay_sets: RelaySets,
    invitation: Option<Vec<u8>>,
    /// The table's name. The core re-checks it against the formation
    /// context's commitment on every open.
    name: String,
    initial_member_name: Option<String>,
    wallet_kind: BrowserTableWalletKind,
}

struct SessionState {
    // Close the command-store lease before releasing the protected Member.
    command_opening: [u8; 32],
    command_store: Arc<Mutex<command_store::Opening>>,
    // Close the native wallet before releasing the protected Member lease.
    wallet: Option<Arc<BrowserWallet>>,

    member: session_retirement::OwnedMember,

    advisory_snapshot: Option<BrowserTableSnapshot>,
    /// The last answer to "which seats is the table waiting for", and when it was worked
    /// out. See `send_waiting_seats`.
    send_waiting: std::cell::RefCell<Option<(Instant, Vec<u32>)>>,

    tally_storage: tally_storage::Worker,

    custody: Custody,
    context: SessionContext,
    home: PathBuf,
    wallet_open: wallet_open::Opening,
    preparation_commit: preparation::Lane,
    wallet_scan_turn: std::sync::Weak<wallet_scan::AcquisitionTurn>,
    motions: Vec<BrowserTableMotion>,
    evidence: LocalWalletView,
    chain: ObservedChain,
    backend_health: BrowserTableBackendHealth,
    chain_retry_at: Option<u64>,
    revision: u64,
    acquisition_generation: u64,
    wallet_facts: WalletFacts,
    wallet_freshness: Arc<Mutex<BrowserTableWalletFreshness>>,
    execution_now: u64,
    proposal_backfill_cursor: u64,
    tally_projection: tally_status::Cache,

    opening_handoff: opening_handoff::Handoff,
    chain_scan_cursor: u64,
    broadcast_cursor: u64,
    /// Payments this device's own chain readings have seen sent and the wallet did not
    /// list when last read, newest last, at most [`SENT_SEEN_LIMIT`]. See `sent_unlisted`.
    sent_seen: std::collections::VecDeque<Txid>,
    /// A Post-quantum table's wallet: its own model, in place of the BDK wallet.
    p2mr: p2mr_wallet::P2mrSession,
}

/// How many payments seen sent a session remembers. The host looks once per payment, so
/// one forgotten here after its look costs nothing; the routine scan lists the rest.
const SENT_SEEN_LIMIT: usize = 8;

/// Note a payment this device's own reading shows sent: the core's presence test
/// (`observe_proposal_chain`: confirmed, or the payment itself spends its inputs), on a
/// fresh reading, at most one block deep. Nothing a member said is involved.
fn note_sent(seen: &mut std::collections::VecDeque<Txid>, txid: Txid, observed: ChainSnapshot) {
    let sent = observed.is_fresh
        && observed.confirmations <= 1
        && (observed.confirmations > 0 || observed.spender == Some(txid));
    if !sent || seen.contains(&txid) {
        return;
    }
    if seen.len() == SENT_SEEN_LIMIT {
        seen.pop_front();
    }
    seen.push_back(txid);
}

#[derive(Default)]
struct WalletFacts {
    external_checksum: Option<String>,
    internal_checksum: Option<String>,
    confirmed: u64,
    pending: u64,
    transactions: Vec<BrowserTableWalletTransaction>,
    completed_at: Option<u64>,
}

impl WalletFacts {
    fn capture(wallet: &BrowserWallet) -> Result<Self, BrowserError> {
        let descriptors = wallet.public_descriptors()?;
        let runtime = wallet.lock()?;
        Self::published(&runtime, descriptors)
    }

    fn published(
        runtime: &super::WalletRuntime,
        descriptors: BrowserPublicDescriptors,
    ) -> Result<Self, BrowserError> {
        let row = crate::wallet::db::last_published(&runtime.connection)
            .map_err(BrowserError::database)?;
        let mut result = Self {
            external_checksum: Some(descriptors.external_checksum),
            internal_checksum: Some(descriptors.internal_checksum),
            ..Self::default()
        };
        if let Some(view) = row {
            if view.scan.wallet_id != runtime.committed_wallet_id()?
                || view.scan.network != runtime.network()?.label()
            {
                return Err(BrowserError::database("published wallet identity mismatch"));
            }
            result.completed_at = Some(view.completed);
            result.confirmed = view.confirmed;
            result.pending = view.pending;
            result.transactions =
                serde_json::from_slice(&view.activity).map_err(BrowserError::database)?;
        }
        Ok(result)
    }

    fn publish(
        &mut self,
        runtime: &super::WalletRuntime,
        revision: i64,
        now: u64,
    ) -> Result<(), BrowserError> {
        let activity = serde_json::to_vec(&self.transactions).map_err(BrowserError::database)?;
        let balance = super::mobile_balance(&runtime.wallet);
        let tip = runtime.wallet.latest_checkpoint().block_id();
        let scan = super::db::ScanFacts {
            wallet_id: runtime.committed_wallet_id()?,
            network: runtime.network()?.label().to_owned(),
            tip_height: tip.height,
            tip_hash: tip.hash,
            trusted_pending: balance.trusted_pending_sat,
            untrusted_pending: balance.untrusted_pending_sat,
            immature: balance.immature_sat,
            trusted_spendable: balance.trusted_spendable_sat,
            total: balance.total_sat,
        };
        let view = crate::wallet::db::Published {
            revision,
            completed: now,
            confirmed: self.confirmed,
            pending: self.pending,
            activity,
            scan,
        };
        if !crate::wallet::db::publish(&runtime.connection, &view)
            .map_err(BrowserError::database)?
        {
            return Err(invalid(
                "wallet changed before publishing the completed scan",
            ));
        }
        self.completed_at = Some(now);
        Ok(())
    }

    fn from_wallet(
        db: &rusqlite::Connection,
        wallet: &bdk_wallet::Wallet,
        descriptors: crate::wallet::BrowserPublicDescriptors,
    ) -> Result<Self, BrowserError> {
        let balance = crate::wallet::mobile_balance(wallet);
        Ok(Self {
            external_checksum: Some(descriptors.external_checksum),
            internal_checksum: Some(descriptors.internal_checksum),
            completed_at: None,
            confirmed: balance.confirmed_sat,
            pending: balance.trusted_pending_sat + balance.untrusted_pending_sat,
            transactions: wallet_activity::recent_with_seen(wallet, |txid, _| {
                use rusqlite::OptionalExtension;
                db.query_row(
                    "SELECT wall_time FROM rt_seen WHERE txid=?",
                    [txid.to_string()],
                    |row| row.get(0),
                )
                .optional()
                .map_err(BrowserError::database)
            })?,
        })
    }
}

/// One current-core member and BDK wallet with independent backend acquisition.

pub struct BrowserTableSession {
    failure_recovery: Mutex<command_outcomes::recovery::FailureController>,
    preparation_recovery: Mutex<command_outcomes::recovery::ReviewController>,
    command_recovery: Mutex<command_outcomes::recovery::Controller>,
    // Drop our extra handle before the state-owned store and Member.
    command_outcomes: Arc<Mutex<command_store::Opening>>,
    inner: Arc<Mutex<SessionState>>,
    execution: Arc<crate::wallet::network_runtime::ExecutionBinding>,
    application: crate::wallet::network_runtime::ExecutionBinding,
    visible_execution: Arc<crate::wallet::network_runtime::ExecutionBinding>,
    freshness: Arc<Mutex<BrowserTableWalletFreshness>>,
    preparation_commit: preparation::Lane,
    relay_execution: Arc<relay_execution::RelayExecution>,
    formation_relay_execution: Arc<relay_execution::RelayExecution>,
    visible_relay_execution: Arc<relay_execution::VisibleRelayExecution>,
    backend: Arc<Mutex<BackendConnection>>,
    developer_log: Arc<Mutex<developer_log::DeveloperLogContext>>,
    wallet_open_owner: crate::wallet::network_runtime::ExecutionToken,
}

impl Drop for BrowserTableSession {
    fn drop(&mut self) {
        self.wallet_open_owner.revoke();
        self.revoke_execution();
    }
}

// UniFFI owns argument values across the language boundary.
#[allow(clippy::needless_pass_by_value)]

impl BrowserTableSession {
    /// Adopt independently revocable execution and saved-result application authority.
    pub fn set_execution(
        &self,
        execution: Arc<crate::wallet::BrowserExecutionHandle>,
        application: Arc<crate::wallet::BrowserExecutionHandle>,
    ) -> Result<(), BrowserError> {
        self.execution
            .adopt_pair(&self.application, execution.token(), application.token())
    }

    pub fn revoke_execution(&self) {
        self.visible_execution.revoke();
        self.execution.revoke();
        self.application.revoke();
    }

    /// Admit automatic setup delivery while the UI is visible. This does not
    /// renew the durable background episode or supply general session authority.
    pub fn set_visible_execution(
        &self,
        visible: Arc<crate::wallet::BrowserExecutionHandle>,
    ) -> Result<(), BrowserError> {
        self.visible_execution.adopt(visible.token())
    }

    /// Revokes foreground-only transport immediately, including queued writes.
    /// General execution may remain alive for independently eligible background work.
    pub fn revoke_visible_execution(&self) {
        self.visible_execution.revoke();
    }

    /// Attach local developer diagnostics without granting any wallet authority.
    pub fn set_developer_log(&self, log: Arc<BrowserTableDeveloperLog>) {
        self.set_developer_log_context(log.context(None));
    }

    /// Found a table: its spending mechanism, quorum, optional own name and
    /// relay sets are committed before any invitation. This is the only way
    /// to found a table, so no host can create one of a kind it did not choose.
    ///
    /// # Errors
    /// Rejects invalid configuration or custody, a conflicting existing identity, or a store that cannot be opened durably.

    pub fn create_table_named_typed(
        home_directory: String,
        network: BrowserNetwork,
        runtime_custody_file_descriptor: i32,
        table_name: String,
        initial_member_name: Option<String>,
        members: u32,
        threshold: u32,
        formation_relay_urls: Vec<String>,
        wallet_relay_urls: Vec<String>,
        current_time_seconds: u64,
        wallet_kind: BrowserTableWalletKind,
    ) -> Result<Arc<Self>, BrowserError> {
        BrowserTableCreateJob::new(
            home_directory,
            network,
            runtime_custody_file_descriptor,
            table_name,
            initial_member_name,
            members,
            threshold,
            formation_relay_urls,
            wallet_relay_urls,
            current_time_seconds,
            wallet_kind,
            crate::wallet::BrowserExecutionHandle::new(None),
        )?
        .wait()
    }

    /// Admit an exact authenticated invitation through a private descriptor.
    ///
    /// # Errors
    /// Rejects an invalid invitation or custody descriptor, a different established table, or unavailable durable storage.

    pub fn join_invitation(
        home_directory: String,
        network: BrowserNetwork,
        runtime_custody_file_descriptor: i32,
        invitation_file_descriptor: i32,
        current_time_seconds: u64,
    ) -> Result<Arc<Self>, BrowserError> {
        Self::join_invitation_named(
            home_directory,
            network,
            runtime_custody_file_descriptor,
            invitation_file_descriptor,
            None,
            current_time_seconds,
        )
    }

    /// Development constructor; applications commit consent through accept_named first.

    pub fn join_invitation_named(
        home_directory: String,
        network: BrowserNetwork,
        runtime_custody_file_descriptor: i32,
        invitation_file_descriptor: i32,
        initial_member_name: Option<String>,
        current_time_seconds: u64,
    ) -> Result<Arc<Self>, BrowserError> {
        validate_initial_member_name(initial_member_name.as_deref())?;
        let home = private_home(&home_directory)?;
        let custody = Custody::from_fd(runtime_custody_file_descriptor)?;
        let bytes = read_attachment(invitation_file_descriptor)?;
        let invitation = invitations::validate_invitation(&bytes, network)?;
        let context = if crate::wallet::os::exists(home.join(METADATA_FILE)) {
            let context = read_context(&home, &custody)?;
            if context.invitation.as_deref() != Some(bytes.as_slice())
                || context.initial_member_name != initial_member_name
            {
                return Err(invalid("invitation differs from the established table"));
            }
            context
        } else {
            let context = SessionContext {
                identity: invitation.identity.clone(),
                relay_sets: invitation.relay_sets().clone(),
                invitation: Some(bytes.to_vec()),
                name: invitation.name().to_owned(),
                initial_member_name,
                wallet_kind: invitation_wallet_kind(&invitation)?,
            };
            validate_relays(context.relay_sets.formation())?;
            validate_relays(context.relay_sets.wallet())?;
            write_context(&home, &custody, &context)?;
            context
        };
        Self::construct(home, custody, context, current_time_seconds)
    }

    /// Restore durable local state without a relay fetch or Bitcoin synchronization.
    ///
    /// # Errors
    /// Rejects missing or inconsistent persisted identity, invalid custody, or a store that cannot safely reopen.

    pub fn open(
        home_directory: String,
        runtime_custody_file_descriptor: i32,
        current_time_seconds: u64,
    ) -> Result<Arc<Self>, BrowserError> {
        let home = private_home(&home_directory)?;
        let custody = Custody::from_fd(runtime_custody_file_descriptor)?;
        opening::open(home, custody, current_time_seconds)
    }

    /// Write one canonical invitation without returning bearer bytes to Kotlin.
    ///
    /// # Errors
    /// Rejects an unauthorized seat, an unsuitable output descriptor, or a failed complete write.
    pub fn write_invitation(&self, seat: u8, file_descriptor: i32) -> Result<(), BrowserError> {
        let state = self.lock()?;
        let bytes = archive_jobs::invitation_bytes(&state, seat)?;
        write_attachment(file_descriptor, &bytes)
    }

    /// Copy the complete authenticated recovery archive already held by this session.
    /// This does not advance formation, record a backup, or activate a wallet.
    ///
    /// # Errors
    /// Rejects an unavailable archive, an unsuitable descriptor, or a failed write.
    pub fn export_recovery(&self, file_descriptor: i32, now: u64) -> Result<(), BrowserError> {
        // Retained for binding compatibility; exporting is independent of the clock.
        let _ = now;
        let bytes = { self.lock()?.recovery_export_bytes()? };
        // File I/O must not keep the live protocol owner locked.
        write_attachment(file_descriptor, &bytes)
    }

    /// Authenticate the saved Script/MuSig2 recovery file against this table's
    /// wallet or commit any backup state. FROST has its own stateful gate.
    ///
    /// # Errors
    /// Rejects an unsuitable descriptor, another file kind, a damaged archive,
    /// or a recovery file for a different agreement.
    pub fn verify_sealed_recovery(
        &self,
        file_descriptor: i32,
    ) -> Result<BrowserTableSnapshot, BrowserError> {
        let bytes = read_attachment(file_descriptor)?;
        let mut state = self.lock()?;
        archive_jobs::verify_sealed(&mut state, &bytes)
    }

    /// Twelve English recovery words for this seat.
    ///
    /// # Errors
    /// Returns an error if the custody record cannot be read.
    pub fn software_custody_words(&self) -> Result<Vec<String>, BrowserError> {
        let state = self.lock()?;
        local_actions::software_custody_words(&state)
    }

    /// Public receive and change descriptors after the table has formed.
    ///
    /// # Errors
    /// Rejects an unformed table.
    pub fn public_descriptors(&self) -> Result<BrowserPublicDescriptors, BrowserError> {
        let state = self.lock()?;
        local_actions::public_descriptors(&state)
    }

    /// Restore a formed table from twelve-word custody and a seal-encrypted archive.
    ///
    /// The home must be empty. Wallet identifiers and relay sets come from the
    /// archive, never from a fresh custody derivation.
    ///
    /// # Errors
    /// Rejects an occupied home, custody that is not this table's seat, or an
    /// unreadable recovery file.

    pub fn restore_table(
        home_directory: String,
        runtime_custody_file_descriptor: i32,
        archive_file_descriptor: i32,
        current_time_seconds: u64,
    ) -> Result<Arc<Self>, BrowserError> {
        restore::from_descriptors(
            home_directory,
            runtime_custody_file_descriptor,
            archive_file_descriptor,
            current_time_seconds,
            crate::wallet::network_runtime::ExecutionToken::new(None),
        )?
        .wait()
    }

    /// Project the last durable native state without network I/O.
    ///
    /// # Errors
    /// Fails when the local durable owner requires reopening or its session lock is unavailable.
    pub fn snapshot(&self) -> Result<BrowserTableSnapshot, BrowserError> {
        let snapshot = self.try_projection_state()?.snapshot()?;
        self.developer_log().observe_state(&snapshot);
        Ok(snapshot)
    }

    /// Verified public formation evidence, without exporting custody or history.
    pub fn public_agreement(&self) -> Result<Option<Vec<u8>>, BrowserError> {
        let state = self.lock()?;
        local_actions::public_agreement(&state)
    }

    /// Explicitly approve the exact configuration displayed by the app.
    pub fn approve_formation(
        &self,
        candidate_id: String,
        now: u64,
    ) -> Result<BrowserTableSnapshot, BrowserError> {
        local_actions::synchronous(
            self,
            BrowserTableLocalAction::ApproveFormation { candidate_id },
            now,
        )?
        .snapshot()
    }
    /// Refuse this setup before the installation's final approval.
    pub fn reject_formation(&self, now: u64) -> Result<BrowserTableSnapshot, BrowserError> {
        local_actions::synchronous(self, BrowserTableLocalAction::RejectFormation, now)?.snapshot()
    }

    /// Bounded public invitation facts for the current member, including durable finality.
    pub fn invitation_diagnostics(
        &self,
    ) -> Result<BrowserTableInvitationDiagnostics, BrowserError> {
        let state = self.lock()?;
        local_actions::invitation_diagnostics(&state)
    }

    /// Immediate display observation: never waits for the member or its pending receipt.
    pub fn try_invitation_diagnostics(
        &self,
    ) -> Result<BrowserTableInvitationDiagnostics, BrowserError> {
        let state = self.try_state("invitation facts are busy")?;
        if state.protocol_storage_pending() {
            return Err(BrowserError::Execution {
                status: crate::wallet::BrowserExecutionStatus::Deferred,
                details: "invitation facts await local completion".into(),
            });
        }
        local_actions::invitation_diagnostics(&state)
    }

    /// Compatibility composition. Android runs these two drivers independently.
    ///
    /// # Errors
    /// Returns relay or local-store errors; backend unavailability is projected in the returned snapshot.
    pub fn drive(
        &self,
        electrum_endpoint: Option<String>,
        current_time_seconds: u64,
    ) -> Result<BrowserTableSnapshot, BrowserError> {
        let snapshot = self.drive_relay(current_time_seconds)?;
        match electrum_endpoint {
            Some(endpoint) if snapshot.phase == BrowserTablePhase::Formed => {
                self.refresh_chain(endpoint, current_time_seconds)
            }
            _ => Ok(snapshot),
        }
    }

    /// Reconcile execution deadlines without making a network request.
    pub fn refresh_execution(
        &self,
        current_time_seconds: u64,
    ) -> Result<BrowserTableSnapshot, BrowserError> {
        local_actions::synchronous(
            self,
            BrowserTableLocalAction::RefreshExecution,
            current_time_seconds,
        )?
        .snapshot()
    }

    /// Deliberately retry existing saved formation work without new consent.
    pub fn retry_formation(
        &self,
        current_time_seconds: u64,
    ) -> Result<BrowserTableSnapshot, BrowserError> {
        local_actions::synchronous(
            self,
            BrowserTableLocalAction::RetryFormation,
            current_time_seconds,
        )?
        .snapshot()
    }

    /// Explicit app-open/retry renewal of saved transport work. This never
    /// approves a payment or grants new nonce-use authority.
    pub fn resume_delivery(
        &self,
        current_time_seconds: u64,
    ) -> Result<BrowserTableSnapshot, BrowserError> {
        local_actions::synchronous(
            self,
            BrowserTableLocalAction::ResumeDelivery,
            current_time_seconds,
        )?
        .snapshot()
    }

    /// Progress relay work. Tally builds first acquire any needed fresh Bitcoin
    /// sample outside the member lock; other profiles use retained evidence.
    ///
    /// # Errors
    /// Returns an invalid formation transition, failed durable ordering, or unavailable session state.
    pub fn drive_relay(
        &self,
        current_time_seconds: u64,
    ) -> Result<BrowserTableSnapshot, BrowserError> {
        self.drive_relay_logged(current_time_seconds, &self.developer_log())
    }

    pub fn drive_relay_with_context(
        &self,
        current_time_seconds: u64,
        context: BrowserTableOperationContext,
    ) -> Result<BrowserTableSnapshot, BrowserError> {
        self.drive_relay_logged(
            current_time_seconds,
            &self.developer_log().with_operation(&context),
        )
    }

    /// Bounded common delivery drain for actions and host exit/inactive paths.
    /// This does not renew an episode or create payment consent. Already-started
    /// filesystem completion can outlast the budget; new work will not start.
    pub fn deliver_owed(
        &self,
        budget_ms: u64,
        electrum_endpoint: Option<String>,
        current_time_seconds: u64,
    ) -> Result<BrowserTableSnapshot, BrowserError> {
        if budget_ms == 0 {
            return self.snapshot();
        }
        let end = NativeDeadline::after(Duration::from_millis(budget_ms.min(12_000)))
            .map_err(|_| crate::wallet::network_runtime::ExecutionError::Deadline)?;
        let token = self.execution.capture()?;
        self.deliver_owed_captured(
            end,
            electrum_endpoint.as_deref(),
            current_time_seconds,
            &token,
        )
    }

    /// Queue fresh relay envelopes carrying the retained original signatures.
    /// This needs no new spending approval or Bitcoin backend connection.
    ///
    /// # Errors
    /// Rejects an unknown motion, unavailable retained evidence, or failed persistence.
    pub fn republish_motion(
        &self,
        txid: String,
        current_time_seconds: u64,
    ) -> Result<BrowserTableSnapshot, BrowserError> {
        local_actions::synchronous(
            self,
            BrowserTableLocalAction::Republish { txid },
            current_time_seconds,
        )?
        .snapshot()
    }

    /// Acquire backend facts outside the Member lock, then apply immutable facts
    /// and durably arm effects. Relay delivery remains runnable during this call.
    ///
    /// # Errors
    /// Rejects an invalid backend endpoint or local persistence failure; backend availability is reported in the snapshot.
    pub fn refresh_chain(
        &self,
        electrum_endpoint: String,
        current_time_seconds: u64,
    ) -> Result<BrowserTableSnapshot, BrowserError> {
        self.refresh_chain_logged(
            electrum_endpoint,
            current_time_seconds,
            None,
            &self.developer_log(),
        )
    }

    pub fn refresh_chain_with_context(
        &self,
        electrum_endpoint: String,
        current_time_seconds: u64,
        context: BrowserTableOperationContext,
    ) -> Result<BrowserTableSnapshot, BrowserError> {
        self.refresh_chain_logged(
            electrum_endpoint,
            current_time_seconds,
            None,
            &self.developer_log().with_operation(&context),
        )
    }

    /// Scan the formed descriptor wallet against the explicitly selected backend.
    ///
    /// # Errors
    /// Returns scan, wallet persistence, or subsequent chain-refresh errors.
    pub fn sync_wallet(
        &self,
        electrum_endpoint: String,
    ) -> Result<BrowserTableSnapshot, BrowserError> {
        self.sync_wallet_logged(electrum_endpoint, None, &self.developer_log())
    }

    pub fn sync_wallet_with_context(
        &self,
        electrum_endpoint: String,
        context: BrowserTableOperationContext,
    ) -> Result<BrowserTableSnapshot, BrowserError> {
        self.sync_wallet_logged(
            electrum_endpoint,
            None,
            &self.developer_log().with_operation(&context),
        )
    }

    /// Explicit recovery discovery for both descriptor branches. A finite gap
    /// limit cannot prove that no addresses were used beyond that gap.
    pub fn scan_recovery_wallet(
        &self,
        electrum_endpoint: String,
        stop_gap: u32,
    ) -> Result<BrowserTableSnapshot, BrowserError> {
        self.scan_recovery_wallet_logged(electrum_endpoint, stop_gap, &self.developer_log())
    }

    pub fn scan_recovery_wallet_with_context(
        &self,
        electrum_endpoint: String,
        stop_gap: u32,
        context: BrowserTableOperationContext,
    ) -> Result<BrowserTableSnapshot, BrowserError> {
        self.scan_recovery_wallet_logged(
            electrum_endpoint,
            stop_gap,
            &self.developer_log().with_operation(&context),
        )
    }

    /// Discover wallet receipts and confirmation changes without signing or broadcasting.
    /// Reuse persisted discovery coverage for incremental polling, scanning both descriptor
    /// branches when coverage is absent or the chain has advanced or reorganized.
    ///
    /// # Errors
    /// Backend failures remain distinguishable from local persistence failures so the host can
    /// retry unavailable balance updates without hiding a damaged local store.
    pub fn refresh_wallet(
        &self,
        electrum_endpoint: String,
    ) -> Result<BrowserTableSnapshot, BrowserError> {
        self.refresh_wallet_logged(electrum_endpoint, &self.developer_log())
    }

    pub fn refresh_wallet_with_context(
        &self,
        electrum_endpoint: String,
        context: BrowserTableOperationContext,
    ) -> Result<BrowserTableSnapshot, BrowserError> {
        self.refresh_wallet_logged(
            electrum_endpoint,
            &self.developer_log().with_operation(&context),
        )
    }

    /// Prepare a BDK payment and return its exact opaque native review.
    ///
    /// # Errors
    /// Rejects invalid payment details, insufficient eligible funds, stale evidence, or failed durable preparation.
    pub fn prepare_payment(
        &self,
        recipient: String,
        amount_sat: u64,
        fee_rate_sat_per_vb: u64,
        electrum_endpoint: String,
        current_time_seconds: u64,
    ) -> Result<Arc<BrowserTableReview>, BrowserError> {
        self.prepare_payment_logged(
            recipient,
            amount_sat,
            fee_rate_sat_per_vb,
            electrum_endpoint,
            current_time_seconds,
            None,
            None,
            &self.developer_log(),
        )
    }

    pub fn prepare_payment_with_context(
        &self,
        recipient: String,
        amount_sat: u64,
        fee_rate_sat_per_vb: u64,
        electrum_endpoint: String,
        current_time_seconds: u64,
        context: BrowserTableOperationContext,
    ) -> Result<Arc<BrowserTableReview>, BrowserError> {
        self.prepare_payment_logged(
            recipient,
            amount_sat,
            fee_rate_sat_per_vb,
            electrum_endpoint,
            current_time_seconds,
            None,
            None,
            &self.developer_log().with_operation(&context),
        )
    }

    /// Build a separately reviewed recovery replacement from exactly the saved
    /// parent's input set. No ordinary selection or spare-funds fallback runs.
    pub fn prepare_recovery_replacement(
        &self,
        parent_txid: String,
        recipient: String,
        amount_sat: u64,
        fee_rate_sat_per_vb: u64,
        electrum_endpoint: String,
        current_time_seconds: u64,
    ) -> Result<Arc<BrowserTableReview>, BrowserError> {
        self.prepare_recovery_replacement_logged(
            parent_txid,
            recipient,
            amount_sat,
            fee_rate_sat_per_vb,
            electrum_endpoint,
            current_time_seconds,
            None,
            None,
            &self.developer_log(),
        )
    }

    pub fn prepare_recovery_replacement_with_context(
        &self,
        parent_txid: String,
        recipient: String,
        amount_sat: u64,
        fee_rate_sat_per_vb: u64,
        electrum_endpoint: String,
        current_time_seconds: u64,
        context: BrowserTableOperationContext,
    ) -> Result<Arc<BrowserTableReview>, BrowserError> {
        self.prepare_recovery_replacement_logged(
            parent_txid,
            recipient,
            amount_sat,
            fee_rate_sat_per_vb,
            electrum_endpoint,
            current_time_seconds,
            None,
            None,
            &self.developer_log().with_operation(&context),
        )
    }

    /// Independently review one received or retained motion without approving it.
    ///
    /// # Errors
    pub fn review_motion(
        &self,
        txid: String,
        electrum_endpoint: String,
    ) -> Result<Arc<BrowserTableReview>, BrowserError> {
        self.review_motion_logged(txid, electrum_endpoint, &self.developer_log())
    }

    pub fn review_motion_with_context(
        &self,
        txid: String,
        electrum_endpoint: String,
        context: BrowserTableOperationContext,
    ) -> Result<Arc<BrowserTableReview>, BrowserError> {
        self.review_motion_logged(
            txid,
            electrum_endpoint,
            &self.developer_log().with_operation(&context),
        )
    }

    pub fn proposal_is_settled(&self, txid: String) -> Result<bool, BrowserError> {
        self.try_projection_state()?
            .member
            .settled_payment(&parse_txid(&txid)?)
            .map(|value| value.is_some())
            .map_err(core_error)
    }

    /// Sign exactly the reviewed payment and durably enqueue its contribution.
    ///
    /// # Errors
    /// Rejects stale or changed evidence, conflicting signing liability, or an approval that cannot be committed durably.
    pub fn approve_and_sign(
        &self,
        review: Arc<BrowserTableReview>,
        electrum_endpoint: String,
        current_time_seconds: u64,
        overlap_acknowledgement: Option<String>,
    ) -> Result<BrowserTableApprovalReceipt, BrowserError> {
        self.approve_and_sign_logged(
            review,
            electrum_endpoint,
            current_time_seconds,
            overlap_acknowledgement,
            None,
            None,
            &self.developer_log(),
        )
    }

    pub fn approve_and_sign_with_context(
        &self,
        review: Arc<BrowserTableReview>,
        electrum_endpoint: String,
        current_time_seconds: u64,
        overlap_acknowledgement: Option<String>,
        context: BrowserTableOperationContext,
    ) -> Result<BrowserTableApprovalReceipt, BrowserError> {
        self.approve_and_sign_logged(
            review,
            electrum_endpoint,
            current_time_seconds,
            overlap_acknowledgement,
            None,
            None,
            &self.developer_log().with_operation(&context),
        )
    }
}

impl BrowserTableSession {
    fn refresh_wallet_logged(
        &self,
        electrum_endpoint: String,
        parent: &developer_log::DeveloperLogContext,
    ) -> Result<BrowserTableSnapshot, BrowserError> {
        logged_wallet_action(parent, "wallet.refresh", |log| {
            self.update_wallet(
                &electrum_endpoint,
                crate::wallet::BrowserRoundtableChainRefresh::Covered,
                log,
            )
        })
    }
    fn sync_wallet_logged(
        &self,
        electrum_endpoint: String,
        captured: Option<&crate::wallet::network_runtime::ExecutionToken>,
        parent: &developer_log::DeveloperLogContext,
    ) -> Result<BrowserTableSnapshot, BrowserError> {
        let token = captured
            .cloned()
            .map(Ok)
            .unwrap_or_else(|| self.execution.capture())?;
        logged_wallet_action(parent, "wallet.sync", |log| {
            self.update_wallet_scan_captured(
                &electrum_endpoint,
                crate::wallet::BrowserRoundtableChainRefresh::FullScan,
                20,
                &token,
                log,
            )?;
            self.refresh_chain_logged(electrum_endpoint, WallClock.now_unix(), Some(&token), log)
        })
    }
    fn scan_recovery_wallet_logged(
        &self,
        electrum_endpoint: String,
        stop_gap: u32,
        parent: &developer_log::DeveloperLogContext,
    ) -> Result<BrowserTableSnapshot, BrowserError> {
        let token = self.execution.capture()?;
        logged_wallet_action(parent, "wallet.recovery_scan", |log| {
            if !matches!(stop_gap, 20 | 1_000 | 10_000) {
                return Err(invalid(
                    "choose a recovery scan depth of 20, 1000, or 10000",
                ));
            }
            self.update_wallet_scan_captured(
                &electrum_endpoint,
                crate::wallet::BrowserRoundtableChainRefresh::ExplicitRecovery,
                stop_gap,
                &token,
                log,
            )?;
            self.refresh_chain_logged(electrum_endpoint, WallClock.now_unix(), Some(&token), log)
        })
    }
    fn review_motion_logged(
        &self,
        txid: String,
        electrum_endpoint: String,
        parent: &developer_log::DeveloperLogContext,
    ) -> Result<Arc<BrowserTableReview>, BrowserError> {
        let _ = electrum_endpoint; // Compatibility argument; retained evidence only.
        proposal_open::logged(parent, || {
            let mut state = self.try_projection_state()?;
            proposal_open::review(&mut state, &txid, |_| Ok(()))
        })
    }
    fn prepare_payment_logged(
        &self,
        recipient: String,
        amount_sat: u64,
        fee_rate_sat_per_vb: u64,
        electrum_endpoint: String,
        current_time_seconds: u64,
        captured: Option<&crate::wallet::network_runtime::ExecutionToken>,
        intent: Option<command_outcomes::RecordedCommand>,
        parent: &developer_log::DeveloperLogContext,
    ) -> Result<Arc<BrowserTableReview>, BrowserError> {
        let log = parent.operation("payment.prepare");
        let started = Instant::now();
        let original_bound = NativeDeadline::after(Duration::from_secs(120))
            .unwrap_or_else(|_| NativeDeadline::expired());
        bitcoin_event(
            &log,
            "payment.prepare",
            "started",
            None,
            "Preparing a BDK payment",
            || serde_json::json!({"fee_rate_sat_per_vb": fee_rate_sat_per_vb}),
        );
        let result = (|| {
            let token = captured
                .cloned()
                .map(Ok)
                .unwrap_or_else(|| self.execution.capture())?;
            let deadline = intent
                .and_then(|command| command.deadline())
                .unwrap_or(original_bound);
            let deadline = token
                .deadline()
                .map_or(deadline, |limit| limit.intersect(deadline));
            self.update_wallet_scan_captured_until(
                &electrum_endpoint,
                crate::wallet::BrowserRoundtableChainRefresh::ExplicitRecovery,
                20,
                &token,
                &log,
                Some(deadline),
            )
            .map_err(|error| prepare_mobile_error(PrepareStage::SyncWallet, error))?;
            preparation::Job::start(
                self,
                preparation::Request {
                    recipient,
                    amount_sat,
                    fee_rate_sat_per_vb,
                    parent: None,
                },
                current_time_seconds,
                &token,
                intent,
                deadline,
            )?
            .wait()
        })();
        match &result {
            Ok(review) => bitcoin_event(
                &log,
                "payment.prepare",
                "completed",
                Some(&review.facts.txid),
                "Payment prepared for review",
                || {
                    serde_json::json!({
                        "elapsed_ms": elapsed_millis(started), "persisted": true,
                    })
                },
            ),
            Err(error) => record_bitcoin_failure(&log, "payment.prepare", None, started, error),
        }
        result
    }
    fn prepare_recovery_replacement_logged(
        &self,
        parent_txid: String,
        recipient: String,
        amount_sat: u64,
        fee_rate_sat_per_vb: u64,
        electrum_endpoint: String,
        current_time_seconds: u64,
        captured: Option<&crate::wallet::network_runtime::ExecutionToken>,
        intent: Option<command_outcomes::RecordedCommand>,
        parent: &developer_log::DeveloperLogContext,
    ) -> Result<Arc<BrowserTableReview>, BrowserError> {
        let log = parent.operation("payment.prepare_replacement");
        let started = Instant::now();
        let original_bound = NativeDeadline::after(Duration::from_secs(120))
            .unwrap_or_else(|_| NativeDeadline::expired());
        bitcoin_event(
            &log,
            "payment.prepare_replacement",
            "started",
            None,
            "Preparing a recovery replacement",
            || serde_json::json!({"fee_rate_sat_per_vb": fee_rate_sat_per_vb}),
        );
        let result = (|| {
            let token = captured
                .cloned()
                .map(Ok)
                .unwrap_or_else(|| self.execution.capture())?;
            let deadline = intent
                .and_then(|command| command.deadline())
                .unwrap_or(original_bound);
            let deadline = token
                .deadline()
                .map_or(deadline, |limit| limit.intersect(deadline));
            self.update_wallet_scan_captured_until(
                &electrum_endpoint,
                crate::wallet::BrowserRoundtableChainRefresh::ExplicitRecovery,
                20,
                &token,
                &log,
                Some(deadline),
            )
            .map_err(|error| prepare_mobile_error(PrepareStage::SyncWallet, error))?;
            preparation::Job::start(
                self,
                preparation::Request {
                    recipient,
                    amount_sat,
                    fee_rate_sat_per_vb,
                    parent: Some(parse_txid(&parent_txid)?),
                },
                current_time_seconds,
                &token,
                intent,
                deadline,
            )?
            .wait()
        })();
        match &result {
            Ok(review) => bitcoin_event(
                &log,
                "payment.prepare_replacement",
                "completed",
                Some(&review.facts.txid),
                "Payment prepared for review",
                || {
                    serde_json::json!({
                        "elapsed_ms": elapsed_millis(started), "persisted": true,
                    })
                },
            ),
            Err(error) => {
                record_bitcoin_failure(&log, "payment.prepare_replacement", None, started, error)
            }
        }
        result
    }
    fn approve_and_sign_logged(
        &self,
        review: Arc<BrowserTableReview>,
        electrum_endpoint: String,
        current_time_seconds: u64,
        overlap_acknowledgement: Option<String>,
        captured: Option<&crate::wallet::network_runtime::ExecutionToken>,
        command: Option<command_outcomes::RecordedCommand>,
        parent: &developer_log::DeveloperLogContext,
    ) -> Result<BrowserTableApprovalReceipt, BrowserError> {
        let log = parent
            .operation("payment.approve")
            .with_endpoint(&electrum_endpoint);
        let started = Instant::now();
        let delivery_end = NativeDeadline::after(Duration::from_secs(12))
            .map_err(|_| crate::wallet::network_runtime::ExecutionError::Deadline)?;
        let correlation = review.review.txid().to_string();
        bitcoin_event(
            &log,
            "payment.approve",
            "started",
            Some(&correlation),
            "Checking and saving payment approval",
            || serde_json::json!({}),
        );
        let mut delivery_token = None;
        let mut result: Result<BrowserTableApprovalReceipt, BrowserError> = (|| {
            let payment = review.review.payment()?;
            let operation_started = Instant::now();
            let token = captured
                .cloned()
                .map(Ok)
                .unwrap_or_else(|| self.execution.capture())?;
            delivery_token = Some(token.clone());
            let phase_deadline = NativeDeadline::after(Duration::from_secs(6))
                .unwrap_or_else(|_| NativeDeadline::expired());
            let (wallet, evidence) = {
                let state = self.lock()?;
                (state.require_wallet()?, state.evidence.clone())
            };
            let client = self.backend_client_until(
                &electrum_endpoint,
                wallet.network()?,
                phase_deadline,
                &token,
            )?;
            let reader = ElectrumChain {
                developer_log: log.clone(),
                client: &client,
                wallet: evidence.clone(),
                deadline: phase_deadline,
                remaining_requests: Cell::new(256),
                input_facts: Default::default(),
            };
            let chain = ObservedChain::for_approval(&reader, payment)
                .ok_or_else(|| invalid("fresh Bitcoin input evidence is unavailable"))?;
            client.check()?;
            let evidence_epoch = client.evidence_epoch();
            drop(reader);
            drop(client);
            let mut state = self.lock()?;
            check_preflight_current(&evidence_epoch, phase_deadline)?;
            let ack = proposals::parse_ack(overlap_acknowledgement.as_deref())?;
            let evidence = state.evidence.clone();

            state
                .member
                .tally_approval_preflight(&evidence, payment)
                .map_err(approve_spend_error)?;
            let _approval = self.begin_recorded_command(&token, command)?;
            let current_time_seconds =
                current_time_seconds.saturating_add(operation_started.elapsed().as_secs());
            state.execution_now = current_time_seconds;

            let consent_was_saved = state
                .member
                .approval_saved_for_review(payment)
                .map_err(core_error)?;
            state.require_synced_spend_view(&token)?;
            let expected_slot = state.context.identity.my_slot;
            let committed = state.member.approve_with_wallet(
                &evidence,
                &chain,
                payment,
                ack,
                current_time_seconds,
                |request| wallet.sign_reviewed_script(request, expected_slot),
            );

            state.capture_tally_storage(&tally_storage::original_execution(
                token.clone(),
                evidence_epoch.clone(),
                phase_deadline,
            ));
            let txid = match committed {
                Ok(receipt) => receipt.txid,
                Err(
                    roundtable::table::member::SpendError::Signing
                    | roundtable::table::member::SpendError::SigningRouteBlocked
                    | roundtable::table::member::SpendError::StaleChain,
                ) if state.member.policy().is_none()
                    && state
                        .member
                        .approval_saved_for_review(payment)
                        .map_err(core_error)? =>
                {
                    review.review.txid()
                }
                Err(error) => return Err(approve_spend_error(error)),
            };

            {
                // Synchronous compatibility API only: drive the same retained
                // Member completion, releasing the session between polls. The
                // command executor has separate asynchronous completion turns.
                let _pending = if !consent_was_saved {
                    state
                        .member
                        .retain_pending_tally_approval(
                            payment,
                            phase_deadline,
                            tally_storage::original_admission(
                                token.clone(),
                                evidence_epoch.clone(),
                                phase_deadline,
                            ),
                        )
                        .map_err(core_error)?
                } else {
                    None
                };
                while state.member.storage_pending() || state.tally_storage.pending() {
                    token.check()?;
                    check_preflight_current(&evidence_epoch, phase_deadline)?;
                    if state.poll_tally_worker(&self.inner)? {
                        break;
                    }
                    drop(state);
                    crate::wallet::wait::again(Duration::from_millis(1));
                    state = self.lock()?;
                }
                if !state
                    .member
                    .approval_saved_for_review(payment)
                    .map_err(core_error)?
                {
                    return Err(invalid("approval consent was not durably saved"));
                }
            }
            state.revision = state.revision.saturating_add(1);
            state.acquisition_generation = state.acquisition_generation.saturating_add(1);
            state.chain.merge_display(&chain);
            // Display refresh is a separate result after irreversible approval.
            let display = state.chain.clone();
            let contribution = state.member.observe_approval_signature(&evidence, &txid);
            let signed = matches!(contribution, Ok(std::task::Poll::Ready(true)));
            let refresh_pending = !matches!(contribution, Ok(std::task::Poll::Ready(_)))
                || state.project_motions(&evidence, &display).is_err();
            Ok(BrowserTableApprovalReceipt {
                txid: txid.to_string(),
                signed,
                persisted: true,
                refresh_pending,
            })
        })();
        if let (Ok(receipt), Some(token)) = (&mut result, delivery_token.as_ref()) {
            if delivery_end.remaining().is_ok() {
                // Delivery failure cannot undo the committed approval. The
                // snapshot and episode retain accurate pending/retry facts.
                let _ = self.deliver_owed_captured(
                    delivery_end,
                    Some(&electrum_endpoint),
                    current_time_seconds.saturating_add(started.elapsed().as_secs()),
                    token,
                );
            }

            if let Ok(mut state) = self.try_state("approval projection is busy") {
                if state.uses_tally_status() {
                    // Delivery may have completed the original signature since
                    // commit. Only its current verified row can add that fact.
                    if !receipt.signed {
                        let evidence = state.evidence.clone();
                        match state
                            .member
                            .observe_approval_signature(&evidence, &review.review.txid())
                        {
                            Ok(std::task::Poll::Ready(signed)) => receipt.signed = signed,
                            _ => receipt.refresh_pending = true,
                        }
                    }
                } else if let Ok(Some(row)) = state.member.proposal_summary(&review.review.txid()) {
                    receipt.signed |= row.own_complete;
                }
            }
        }
        match &result {
            Ok(receipt) => {
                if let Ok(snapshot) = self.lock().and_then(|mut state| state.snapshot()) {
                    log.observe_state(&snapshot);
                }
                bitcoin_event(
                    &log,
                    "payment.approve",
                    "completed",
                    Some(&receipt.txid),
                    "Payment approval saved",
                    || {
                        serde_json::json!({
                            "elapsed_ms": elapsed_millis(started), "persisted": receipt.persisted,
                            "approval_saved": receipt.persisted, "refresh_pending": receipt.refresh_pending,
                        })
                    },
                );
            }
            Err(error) => {
                record_bitcoin_failure(&log, "payment.approve", Some(&correlation), started, error)
            }
        }
        result
    }
}

impl BrowserTableSession {
    fn update_wallet(
        &self,
        endpoint: &str,
        refresh: crate::wallet::BrowserRoundtableChainRefresh,
        parent: &developer_log::DeveloperLogContext,
    ) -> Result<BrowserTableSnapshot, BrowserError> {
        self.update_wallet_scan(endpoint, refresh, 20, parent)
    }

    fn update_wallet_scan(
        &self,
        endpoint: &str,
        refresh: crate::wallet::BrowserRoundtableChainRefresh,
        stop_gap: u32,
        parent: &developer_log::DeveloperLogContext,
    ) -> Result<BrowserTableSnapshot, BrowserError> {
        let token = self.execution.capture()?;
        self.update_wallet_scan_captured(endpoint, refresh, stop_gap, &token, parent)
    }
    fn update_wallet_scan_captured(
        &self,
        endpoint: &str,
        refresh: crate::wallet::BrowserRoundtableChainRefresh,
        stop_gap: u32,
        token: &crate::wallet::network_runtime::ExecutionToken,
        parent: &developer_log::DeveloperLogContext,
    ) -> Result<BrowserTableSnapshot, BrowserError> {
        self.update_wallet_scan_captured_until(endpoint, refresh, stop_gap, token, parent, None)
    }
    fn update_wallet_scan_captured_until(
        &self,
        endpoint: &str,
        refresh: crate::wallet::BrowserRoundtableChainRefresh,
        stop_gap: u32,
        token: &crate::wallet::network_runtime::ExecutionToken,
        parent: &developer_log::DeveloperLogContext,
        until: Option<NativeDeadline>,
    ) -> Result<BrowserTableSnapshot, BrowserError> {
        let log = parent.operation("wallet.scan").with_endpoint(endpoint);
        let started = Instant::now();
        let deadline = until.unwrap_or_else(|| {
            NativeDeadline::after(Duration::from_secs(120))
                .unwrap_or_else(|_| NativeDeadline::expired())
        });
        let mut scan_result = None;
        let job = wallet_scan::Job::new(self, endpoint, stop_gap, refresh, token, deadline);
        bitcoin_event(
            &log,
            "wallet.scan",
            "started",
            None,
            "Refreshing the BDK wallet",
            || {
                serde_json::json!({
                    "endpoint": endpoint, "stop_gap": stop_gap, "explicit_recovery": refresh == crate::wallet::BrowserRoundtableChainRefresh::ExplicitRecovery,
                })
            },
        );
        let result = (|| {
            let completed = job.wait(|| {}, || {})?;
            scan_result = Some(completed.sync);
            Ok(completed.snapshot)
        })();
        match &result {
            Ok(snapshot) => {
                bitcoin_event(
                    &log,
                    "wallet.scan",
                    "completed",
                    None,
                    "Wallet update persisted",
                    || {
                        serde_json::json!({
                            "elapsed_ms": elapsed_millis(started), "stop_gap": stop_gap,
                            "mode": match scan_result.as_ref().map(|result| result.kind) { Some(crate::wallet::BrowserSyncKind::FullScan) => "full_scan", Some(crate::wallet::BrowserSyncKind::Sync) => "incremental", None => "none" },
                            "recent_activity_rows": snapshot.transactions.len(),
                            "sync": scan_result.as_ref().map(sync_measurements),
                        })
                    },
                );
                log.observe_state(&snapshot);
            }
            Err(error) => record_bitcoin_failure(&log, "wallet.scan", None, started, error),
        }
        result
    }

    fn try_projection_state(&self) -> Result<MutexGuard<'_, SessionState>, BrowserError> {
        let state = self.try_state("session projection is busy")?;
        if state.preparation_commit.pending() || state.proposal_advice_deferred()? {
            return Err(screen_projection::deferred());
        }
        Ok(state)
    }

    fn construct(
        home: PathBuf,
        custody: Custody,
        context: SessionContext,
        now: u64,
    ) -> Result<Arc<Self>, BrowserError> {
        let ownership = session_retirement::claim(&home)?;
        Self::construct_owned(home, custody, context, now, ownership)
    }
    fn construct_owned(
        home: PathBuf,
        custody: Custody,
        context: SessionContext,
        now: u64,
        ownership: session_retirement::Permit,
    ) -> Result<Arc<Self>, BrowserError> {
        let participant = Self::construct_participant(&home, &custody, &context, now)?;
        let member = Self::construct_member(&home, &context, participant, now)?;
        Self::with_member(home, custody, context, member, now, ownership)
    }
    fn construct_participant(
        home: &Path,
        custody: &Custody,
        context: &SessionContext,
        now: u64,
    ) -> Result<Participant, BrowserError> {
        let network = mobile_network(context.identity.network)?;
        let negotiation_layout = StoreLayout::beside(&home, table_home::FORMATION_STORE);
        let account = custody.account(network)?;
        let chain = context.identity.network.negotiation_chain();
        let participant = if !context.identity.is_founder() && context.invitation.is_none() {
            Participant::reopen(
                &negotiation_layout,
                custody.seal(),
                Some(account),
                chain,
                now,
            )
        } else if context.identity.is_founder() {
            Participant::found(
                &negotiation_layout,
                Setup {
                    wallet: context.identity.wallet_id,
                    chain,
                    name: context.name.clone(),
                    formation_routes: context.relay_sets.formation().to_vec(),
                    wallet_routes: context.relay_sets.wallet().to_vec(),
                    members: context.identity.members as u8,
                    threshold: context.identity.threshold as u8,
                    choice: session_choice(context.wallet_kind),
                    minimums: Minimums::default(),
                    required_recipients: vec![0, 1, 2, 3, 4],
                },
                custody.seal(),
                account,
                now,
            )
        } else {
            let invitation = Invitation::decode(
                context
                    .invitation
                    .as_ref()
                    .ok_or_else(|| invalid("invitation context is unavailable"))?,
            )
            .map_err(core_error)?;
            Participant::join(
                &negotiation_layout,
                invitation.negotiated().clone(),
                custody.seal(),
                Some(account),
                chain,
                now,
            )
        }
        .map_err(core_error)?;

        let participant = if context.wallet_kind == BrowserTableWalletKind::Frost {
            let mut participant = participant;
            let host = seeded_custody::frost_host(
                &custody.bytes,
                &context.identity.network.negotiation_chain(),
                context.identity.wallet_id,
            )?;
            participant.enable_frost(host, now).map_err(core_error)?;
            participant
        } else if context.wallet_kind == BrowserTableWalletKind::PostQuantum {
            let mut participant = participant;
            let custody = seeded_custody::p2mr_custody(&custody.bytes)?;
            match participant.enable_p2mr(custody, now) {
                // The static key is still being generated between calls
                // (`signers::p2mr`); formation enrolls in its first poll after.
                Ok(()) | Err(roundtable::table::negotiation::Error::Dependency) => {}
                Err(error) => return Err(core_error(error)),
            }
            participant
        } else {
            participant
        };
        Ok(participant)
    }
    fn construct_member(
        home: &Path,
        context: &SessionContext,
        participant: Participant,
        now: u64,
    ) -> Result<Member, BrowserError> {
        let registry_home = read_wallet_registry(&home)?;
        let registry = StoreLayout::beside(&registry_home, "wallet-policies");
        let mut member = Member::negotiate(
            &StoreLayout::beside(home, table_home::MEMBER_STORE),
            participant,
            registry,
            context.identity.network,
            now,
        )
        .map_err(core_error)?;
        member
            .retain_local_name(context.initial_member_name.as_deref())
            .map_err(core_error)?;
        Ok(member)
    }
    fn with_member(
        home: PathBuf,
        custody: Custody,
        mut context: SessionContext,
        member: Member,
        now: u64,
        ownership: session_retirement::Permit,
    ) -> Result<Arc<Self>, BrowserError> {
        let member = ownership.attach(member).map_err(core_error)?;
        context.identity = member.identity().clone();

        // The verified-address record is not authority and never gates opening:
        // its entries are re-derived against the candidate this seat holds now,
        let wallet_open = wallet_open::Opening::new()?;
        let command_store = command_store::Opening::new(
            wallet_open.owner(),
            member.runtime_scope().map_err(core_error)?,
            context.identity.session_id,
            home.clone(),
        )?;
        let command_opening = command_store.incarnation;
        let command_store = Arc::new(Mutex::new(command_store));
        let wallet_freshness = Arc::new(Mutex::new(wallet_freshness::initial()));
        let state = SessionState {
            send_waiting: std::cell::RefCell::new(None),
            command_store: command_store.clone(),
            command_opening,
            member,
            advisory_snapshot: None,

            tally_storage: Default::default(),

            custody,
            context,
            home,
            wallet: None,
            wallet_open,
            preparation_commit: Default::default(),
            wallet_scan_turn: Default::default(),
            motions: Vec::new(),
            evidence: LocalWalletView::default(),
            chain: ObservedChain::default(),
            backend_health: BrowserTableBackendHealth::Unknown,
            chain_retry_at: None,
            revision: 0,
            acquisition_generation: 0,
            wallet_facts: WalletFacts::default(),
            wallet_freshness: wallet_freshness.clone(),
            execution_now: now,
            proposal_backfill_cursor: 0,
            tally_projection: Default::default(),

            opening_handoff: Default::default(),
            chain_scan_cursor: 0,
            broadcast_cursor: 0,
            sent_seen: Default::default(),
            p2mr: Default::default(),
        };
        let wallet_open_owner = state.wallet_open.owner();
        let preparation_commit = state.preparation_commit.clone();
        let session = Arc::new(Self {
            inner: Arc::new(Mutex::new(state)),
            execution: Arc::new(crate::wallet::network_runtime::ExecutionBinding::default()),
            application: crate::wallet::network_runtime::ExecutionBinding::default(),
            visible_execution: Arc::new(crate::wallet::network_runtime::ExecutionBinding::default()),
            freshness: wallet_freshness,
            preparation_commit,
            command_outcomes: command_store,
            command_recovery: Mutex::new(command_outcomes::recovery::Controller::default()),
            failure_recovery: Mutex::new(command_outcomes::recovery::FailureController::default()),
            preparation_recovery: Mutex::new(
                command_outcomes::recovery::ReviewController::default(),
            ),
            relay_execution: Arc::new(relay_execution::RelayExecution::default()),
            formation_relay_execution: Arc::new(relay_execution::RelayExecution::default()),
            visible_relay_execution: Arc::new(relay_execution::VisibleRelayExecution::default()),
            backend: Arc::new(Mutex::new(BackendConnection::default())),
            developer_log: Arc::new(Mutex::new(developer_log::DeveloperLogContext::default())),
            wallet_open_owner,
        });
        {
            let mut state = session.lock()?;
            state.ensure_wallet(&session.inner)?;
            if !state.wallet_open.pending() {
                let view = state.evidence.clone();
                state.project_motions(&view, &ColdChain)?;
            }
            state.snapshot()?;
        }
        Ok(session)
    }
}

impl BrowserTableSession {
    fn deliver_owed_captured(
        &self,
        end: NativeDeadline,
        endpoint: Option<&str>,
        now: u64,
        token: &crate::wallet::network_runtime::ExecutionToken,
    ) -> Result<BrowserTableSnapshot, BrowserError> {
        relay_delivery::Context::capture(self).deliver_owed_captured(end, endpoint, now, token)
    }
    fn drive_relay_logged(
        &self,
        now: u64,
        parent: &developer_log::DeveloperLogContext,
    ) -> Result<BrowserTableSnapshot, BrowserError> {
        relay_delivery::Context::capture(self).drive_relay_logged(now, parent)
    }
    fn refresh_chain_logged(
        &self,
        endpoint: String,
        now: u64,
        token: Option<&crate::wallet::network_runtime::ExecutionToken>,
        parent: &developer_log::DeveloperLogContext,
    ) -> Result<BrowserTableSnapshot, BrowserError> {
        relay_delivery::Context::capture(self)
            .refresh_chain_logged(endpoint, now, token, parent, None, false)
    }
    fn backend_client_until(
        &self,
        endpoint: &str,
        network: BrowserNetwork,
        deadline: NativeDeadline,
        token: &crate::wallet::network_runtime::ExecutionToken,
    ) -> Result<crate::wallet::electrum_transport::ElectrumLease, BrowserError> {
        relay_delivery::Context::capture(self)
            .backend_client_until(endpoint, network, deadline, token)
    }
    fn try_state(&self, busy: &str) -> Result<MutexGuard<'_, SessionState>, BrowserError> {
        relay_delivery::try_state(&self.inner, busy)
    }
    fn lock(&self) -> Result<MutexGuard<'_, SessionState>, BrowserError> {
        self.inner
            .lock()
            .map_err(|_| BrowserError::internal("RoundTable session is unavailable"))
    }
}

impl SessionState {
    /// Defer advisory reads between original local signing steps. This is not
    /// a pending worker: execution refresh, chain acquisition and relay/payment
    /// progress must keep running, with their existing owner and deadline gates.
    fn local_continuation_ready(&self) -> bool {
        {
            self.member.tally_local_continuation_ready()
        }
    }

    /// Which seats the wallet says it is waiting for before it can start a payment.
    /// Nothing while the table is still opening, and nothing on a table without posted
    /// signing data.
    ///
    /// The answer is advice and is worked out from every member's saved signing data,
    /// which took about a second in the browser on each snapshot. So it is kept: for 30
    /// seconds when nobody is waited for, and for 5 seconds when somebody is, so the line
    /// goes away soon after their data arrives.
    fn send_waiting_seats(&self, opening: bool) -> Vec<u32> {
        {
            if opening {
                return Vec::new();
            }
            if let Some((at, seats)) = self.send_waiting.borrow().as_ref() {
                let kept = if seats.is_empty() { 30 } else { 5 };
                if at.elapsed() < Duration::from_secs(kept) {
                    return seats.clone();
                }
            }
            let seats: Vec<u32> = self
                .member
                .tally_send_waiting_seats()
                .into_iter()
                .map(u32::from)
                .collect();
            *self.send_waiting.borrow_mut() = Some((Instant::now(), seats.clone()));
            seats
        }
    }

    /// Note the payments this reading shows sent that the wallet does not list. One the
    /// wallet has listed since it was noted leaves, and one it lists already is not
    /// noted, so the memory holds only payments still owed a look.
    /// A Post-quantum payment with every signature it needs: sent, or sent by the read that
    /// finds it. Listed for the host's one look at the wallet until the wallet lists it.
    fn note_p2mr_sent(&mut self, txid: Txid) {
        let listed = self
            .wallet_facts
            .transactions
            .iter()
            .any(|listed| listed.txid == txid.to_string());
        if listed || self.sent_seen.contains(&txid) {
            return;
        }
        if self.sent_seen.len() == SENT_SEEN_LIMIT {
            self.sent_seen.pop_front();
        }
        self.sent_seen.push_back(txid);
    }

    fn note_sent_unlisted(&mut self, observed: Vec<(Txid, ChainSnapshot)>) {
        let listed: std::collections::HashSet<&str> = self
            .wallet_facts
            .transactions
            .iter()
            .map(|listed| listed.txid.as_str())
            .collect();
        self.sent_seen
            .retain(|txid| !listed.contains(txid.to_string().as_str()));
        for (txid, observation) in observed {
            if !listed.contains(txid.to_string().as_str()) {
                note_sent(&mut self.sent_seen, txid, observation);
            }
        }
    }

    /// The payments this device's chain readings have seen sent that the wallet does not
    /// list yet (at most [`SENT_SEEN_LIMIT`] compared with the wallet's recent list, in
    /// memory). The host looks at the wallet once for each.
    fn sent_unlisted(&self) -> Vec<String> {
        self.sent_seen
            .iter()
            .map(Txid::to_string)
            .filter(|txid| {
                !self
                    .wallet_facts
                    .transactions
                    .iter()
                    .any(|listed| &listed.txid == txid)
            })
            .collect()
    }

    fn signing_continuation_ready(&self) -> bool {
        {
            self.member.tally_signing_continuation_ready()
        }
    }

    /// Only an already-owned finite public read can defer optional display work.
    /// This is not storage ownership or fresh signing authority. The core uses
    /// the original deadline and releases priority on completion or lost ownership.
    fn delivery_read_priority(&self) -> Result<bool, BrowserError> {
        {
            self.member
                .tally_delivery_read_pending(self.execution_now)
                .map_err(core_error)
        }
    }

    fn proposal_advice_deferred(&self) -> Result<bool, BrowserError> {
        Ok(self.local_continuation_ready() || self.delivery_read_priority()?)
    }

    /// A committed receive owes one newly admitted public projection. This is
    /// neither a storage duty nor permission to repeat the receive operation.
    fn receive_projection_owed(&self) -> bool {
        {
            self.tally_storage.projection_owed()
        }
    }

    /// Include the interval after adoption and before its original result is
    /// collected. A completed worker must not make snapshots or commands ready.
    fn protocol_storage_pending(&self) -> bool {
        self.preparation_commit.pending() || self.protocol_journal_pending()
    }

    // Receipt inspection may read the original Member during preparation, but
    // must still wait for unrelated journal adoption to finish.
    fn protocol_journal_pending(&self) -> bool {
        if self.tally_storage.pending() {
            return true;
        }
        self.member.storage_pending()
    }

    /// Completion is independent of a fresh chain sample or new live owner.
    /// While a preparation holds its lane nothing is polled; otherwise one poll
    /// of the storage workers and the wallet opening (`storage_wait`).
    fn poll_storage_completion(
        &mut self,
        original: &Arc<Mutex<SessionState>>,
    ) -> Result<bool, BrowserError> {
        Ok(self.storage_wait(original, Settle::Wallet)? == StorageWait::Settled)
    }

    /// Capture recovery bytes without a projection, execution lease or store mutation.
    fn recovery_export_bytes(&mut self) -> Result<Vec<u8>, BrowserError> {
        match self.context.wallet_kind {
            BrowserTableWalletKind::Frost => {
                let archive = self
                    .member
                    .export_frost_recovery(self.execution_now)
                    .map_err(core_error)?;
                frost::encode_recovery(&archive)
            }
            BrowserTableWalletKind::ScriptMultisig | BrowserTableWalletKind::Musig2 => {
                let archive = self
                    .member
                    .public_agreement()
                    .map_err(core_error)?
                    .ok_or_else(|| invalid("the complete recovery archive is not available yet"))?;
                recovery::wrap(&self.custody, &archive)
            }
            BrowserTableWalletKind::PostQuantum => {
                let (network, agreement, records) = self.p2mr_recovery_parts()?;
                crate::wallet::p2mr_tracking::encode_recovery_file(network, agreement, records)
                    .map_err(|_| invalid("the Post-quantum recovery file exceeds its bound"))
            }
        }
    }

    /// The parts of a Post-quantum recovery file (spec §6): the network's invitation context
    /// code, the public Agreement and every device record. Not encrypted: all of it is public.
    fn p2mr_recovery_parts(&mut self) -> Result<(u8, Vec<u8>, Vec<Vec<u8>>), BrowserError> {
        let network = match mobile_network(self.context.identity.network)? {
            BrowserNetwork::Shrincsnet => roundtable_p2mr::NETWORK_SHRINCSNET,
            BrowserNetwork::Regtest => roundtable_p2mr::NETWORK_REGTEST,
            _ => return Err(invalid("Post-quantum tables run on Shrincsnet or regtest only")),
        };
        let agreement = self
            .member
            .public_agreement()
            .map_err(core_error)?
            .ok_or_else(|| invalid("the complete recovery archive is not available yet"))?;
        let records = self
            .member
            .p2mr_device_record_bytes()
            .map_err(core_error)?;
        Ok((network, agreement, records))
    }

    /// The watch-only export (`RTBLPQW1`, spec §6): the recovery file and the table's address
    /// secret. It reveals every address of the table, past and future, though it gives no
    /// power to spend; it is written only once the user acknowledged that warning.
    fn p2mr_watch_only_bytes(
        &mut self,
        acknowledged_warning: bool,
    ) -> Result<Vec<u8>, BrowserError> {
        if self.context.wallet_kind != BrowserTableWalletKind::PostQuantum {
            return Err(invalid("only a Post-quantum table has a watch-only export"));
        }
        if !acknowledged_warning {
            return Err(invalid(
                "the watch-only export reveals every address of this table: acknowledge the warning first",
            ));
        }
        let (network, agreement, records) = self.p2mr_recovery_parts()?;
        let secret = self.member.p2mr_address_secret().map_err(core_error)?;
        crate::wallet::p2mr_tracking::encode_watch_only(network, agreement, records, &secret)
            .map_err(|_| invalid("the watch-only export exceeds its bound"))
    }

    fn require_synced_spend_view(
        &self,
        token: &crate::wallet::network_runtime::ExecutionToken,
    ) -> Result<(), BrowserError> {
        token.check()?;
        let unavailable = || BrowserError::Execution {
            status: crate::wallet::BrowserExecutionStatus::Deferred,
            details: "a complete wallet sync is required for this payment".into(),
        };
        let fresh = self
            .wallet_freshness
            .try_lock()
            .map_err(|_| unavailable())?;
        if fresh.state != BrowserTableWalletSyncState::Complete
            || fresh.network_epoch != crate::wallet::electrum_transport::network_epoch()
            || fresh.execution_generation != Some(token.generation())
        {
            return Err(unavailable());
        }
        Ok(())
    }
    fn require_wallet(&self) -> Result<Arc<BrowserWallet>, BrowserError> {
        self.wallet_open.require()?;
        self.wallet
            .clone()
            .ok_or_else(|| invalid("wallet formation is incomplete"))
    }
    fn project_motions(
        &mut self,
        wallet: &impl WalletView,
        chain: &impl ChainView,
    ) -> Result<(), BrowserError> {
        if !self.member.is_formed()
            || self.member.plane() != roundtable::crypto::stream::Plane::Table
        {
            return Ok(());
        }
        // A Post-quantum table's proposals live in its own P2MR database.
        if self.context.wallet_kind == BrowserTableWalletKind::PostQuantum {
            return self.p2mr_project_motions();
        }

        if self.delivery_read_priority()? {
            // Chain refresh and ordinary relay turns also request projections.
            // Coalesce their debt without rebuilding it between public pages.
            self.tally_storage.retain_projection();
            return Ok(());
        }
        #[cfg(debug_assertions)]
        let trace_started = std::env::var_os("MDK_TALLY_TRACE")
            .is_some()
            .then(Instant::now);
        self.maintain_proposal_projection(self.execution_now)?;
        self.backfill_proposal_summaries(wallet, chain)?;
        let page = self
            .member
            .proposal_page_at(&roundtable::store::proposals::MotionPageRequest {
                limit: 8,
                filter: roundtable::store::proposals::MotionFilter::DisplayActive,
                ..Default::default()
            })
            .map_err(core_error)?;
        self.tally_projection
            .include(page.items.iter().map(|r| r.txid));
        self.refresh_tally_projections(wallet)?;
        self.motions = page
            .items
            .iter()
            .map(self.proposal_rows())
            .collect::<Result<Vec<_>, _>>()?;
        #[cfg(debug_assertions)]
        if let Some(started) = trace_started {
            eprintln!(
                "Tally projection timing: work_us={}",
                started.elapsed().as_micros()
            );
        }
        Ok(())
    }

    fn snapshot(&mut self) -> Result<BrowserTableSnapshot, BrowserError> {
        self.project_snapshot(false)
    }

    fn execution_snapshot(&mut self) -> Result<BrowserTableSnapshot, BrowserError> {
        self.project_snapshot(true)
    }

    fn project_snapshot(&mut self, execution: bool) -> Result<BrowserTableSnapshot, BrowserError> {
        #[cfg(all(debug_assertions, feature = "owned-network-qualification"))]
        let mut snapshot_cost = phase_cost::Trace::new("snapshot");
        macro_rules! mark_snapshot {
            ($phase:literal) => {
                #[cfg(all(debug_assertions, feature = "owned-network-qualification"))]
                snapshot_cost.mark($phase);
            };
        }

        if let Some(error) = self.tally_storage.failure() {
            return Err(core_error(error));
        }
        if !self.protocol_storage_pending() {
            self.poll_wallet_open()?;
        }
        let opening = self.wallet_open.pending();
        let post_quantum = self.p2mr_projection();
        mark_snapshot!("poll-open");
        if self.protocol_storage_pending() || (opening && self.advisory_snapshot.is_some()) {
            let mut snapshot =
                self.advisory_snapshot
                    .clone()
                    .ok_or_else(|| BrowserError::Execution {
                        status: crate::wallet::BrowserExecutionStatus::Deferred,
                        details: "protocol storage completion is pending".into(),
                    })?;
            snapshot.storage_pending = true;
            snapshot.work.signing_continuation_ready = false;
            snapshot.work.public_inbox_continuation_ready = false;
            snapshot.formation.can_approve = false;
            snapshot.formation.can_reject = false;
            for motion in &mut snapshot.motions {
                // The table is saving its own work, so these rows are the last ones
                // projected and not current. A Tally approval that was on offer in
                // them stays on offer (`TallyStatus::lapse`): the approval waits for
                // this save, takes its own chain reading and repeats every check.
                match &mut motion.tally {
                    Some(tally) => tally.lapse(),
                    None => motion.can_sign = false,
                }
            }
            if snapshot
                .execution
                .service_deadline_unix
                .is_some_and(|end| end <= self.execution_now)
            {
                snapshot.execution.service_eligible = false;
            }
            let wake = self.execution_now.saturating_add(1);
            snapshot.execution.next_wake_unix = Some(
                snapshot
                    .execution
                    .next_wake_unix
                    .map_or(wake, |old| old.min(wake)),
            );
            mark_snapshot!("pending-display");
            return Ok(snapshot);
        }
        let observation = if execution {
            self.member.observe_execution_at(self.execution_now)
        } else {
            self.member.observe_status_at(self.execution_now)
        };
        let snapshot = observation.member;
        mark_snapshot!("member");
        if snapshot.reopen_required {
            return Err(BrowserError::database(
                "RoundTable store requires reopening after uncertain persistence",
            ));
        }
        if !opening {
            self.maintain_proposal_projection(self.execution_now)?;
        }
        mark_snapshot!("maintenance");
        // Execution refresh still observes current lifecycle, outbox and service
        // deadlines. Optional row reconstruction yields to an original local
        // signing continuation, original public read or owed display update.
        // None invents a pending storage worker. Local read jobs can finish
        // the public projection even when relay execution is no longer active.
        let defer_proposal_rows =
            self.proposal_advice_deferred()? || self.receive_projection_owed();
        // A Post-quantum table's motions come from its own P2MR database
        // (`p2mr_project_motions`); the proposal index holds none of them, and
        // its empty page must not replace them.
        if !opening
            && !defer_proposal_rows
            && self.member.is_formed()
            && self.context.wallet_kind != BrowserTableWalletKind::PostQuantum
        {
            let page = self
                .member
                .proposal_page_at(&roundtable::store::proposals::MotionPageRequest {
                    limit: 8,
                    filter: roundtable::store::proposals::MotionFilter::DisplayActive,
                    ..Default::default()
                })
                .map_err(core_error)?;
            self.motions = page
                .items
                .iter()
                .map(self.proposal_rows())
                .collect::<Result<_, _>>()?;
        }
        mark_snapshot!("proposal-rows");
        // The intervening maintenance touches the operating wallet, not the
        // separate formation owner. Keep the same refusal boundary while using
        // the fresh formation facts acquired for this status observation.
        let delivery = observation.formation_delivery.map_err(core_error)?;
        mark_snapshot!("formation-delivery");
        let (mut phase, admitted) = match snapshot.wave {
            Wave::Created => (BrowserTablePhase::Created, 0),
            Wave::Joining { claimed, .. } => (BrowserTablePhase::Joining, count_u32(claimed)),
            Wave::Approving { .. } => (
                BrowserTablePhase::Approving,
                count_u32(self.context.identity.members - 1),
            ),
            Wave::Formed => (
                // Unanimous approval can precede the final formation relay
                // receipt. Member drains that courier after relay ACKs or
                // verified all-seat certificate receipts, then switches to the
                // separate table identity.
                if snapshot.plane == roundtable::crypto::stream::Plane::Table {
                    BrowserTablePhase::Formed
                } else {
                    BrowserTablePhase::Approving
                },
                count_u32(self.context.identity.members - 1),
            ),
            Wave::Inconsistent => (BrowserTablePhase::Stopped, 0),
            Wave::Cancelled { .. } => (BrowserTablePhase::Canceled, 0),
        };
        if phase != BrowserTablePhase::Formed {
            for motion in &mut self.motions {
                if motion.can_sign {
                    self.revision = self.revision.saturating_add(1);
                }
                motion.can_sign = false;
            }
        }
        if delivery.unsupported_size {
            phase = BrowserTablePhase::Stopped;
        }
        let failure = if self.member.existing_policy_wallet().is_some() {
            Some(BrowserTableFormationFailure::WalletAlreadyPresent)
        } else if delivery.unsupported_size {
            Some(BrowserTableFormationFailure::UnsupportedSize)
        } else {
            match snapshot.wave {
                Wave::Inconsistent => Some(BrowserTableFormationFailure::ConflictingDraft),
                _ => None,
            }
        };
        let success_delivery = delivery.phase.map(|p| BrowserTableDeliveryProgress {
            phase: match p {
                roundtable::table::delivery::DeliveryPhase::Collecting => {
                    BrowserTableDeliveryPhase::Collecting
                }
                roundtable::table::delivery::DeliveryPhase::Stopped => {
                    BrowserTableDeliveryPhase::Stopped
                }
            },
            received: count_u32(delivery.received),
            total: count_u32(delivery.total),
            local_receipts: vec![BrowserTableLocalReceipt {
                seat: u32::from(self.context.identity.my_slot),
                status: if delivery.local_receipt {
                    BrowserTableLocalReceiptStatus::Recorded
                } else {
                    BrowserTableLocalReceiptStatus::Pending
                },
            }],
        });
        mark_snapshot!("formation-summary");
        let broadcast = self
            .member
            .has_proposal_dispatch_work()
            .map_err(core_error)?;
        let wallet_deadline = if phase == BrowserTablePhase::Formed {
            self.member
                .signing_delivery_deadline(self.execution_now)
                .map_err(core_error)?
        } else {
            None
        };
        let wallet_service = wallet_deadline.is_some();
        let service_deadline = delivery.service_deadline;
        mark_snapshot!("execution");
        let stage = match phase {
            BrowserTablePhase::Formed => BrowserTableFormationStage::Ready,
            BrowserTablePhase::Stopped => BrowserTableFormationStage::Stopped,
            BrowserTablePhase::Canceled => BrowserTableFormationStage::Canceled,
            BrowserTablePhase::Approving if self.member.is_certified() => {
                BrowserTableFormationStage::CertifiedHandoff
            }
            BrowserTablePhase::Approving => BrowserTableFormationStage::WaitingApprovals,
            _ => BrowserTableFormationStage::WaitingParticipants,
        };
        let negotiation = observation.negotiation.map_err(core_error)?;
        mark_snapshot!("negotiation");

        let recovery_duty = negotiation
            .as_ref()
            .is_some_and(|r| r.frost.as_ref().is_some_and(|f| f.retirement_blocked));

        let recovery_service =
            recovery_duty && negotiation.as_ref().is_some_and(|r| r.service_active);
        let negotiated_refusal = self
            .member
            .negotiation_refusals()
            .map_err(core_error)?
            .into_iter()
            .next();
        mark_snapshot!("refusals");
        let candidate = negotiation.as_ref().and_then(|r| r.candidate.as_ref());
        let member_seats: Vec<_> = self
            .member
            .member_names()
            .into_iter()
            .map(|seat| BrowserTableMemberSeat {
                bitcoin_key: member_bitcoin_key(candidate, seat.slot, seat.seal_public),
                slot: u32::from(seat.slot),
                seal_public: seat.seal_public.map(|key| format!("{key:x}")),
                publisher_public: seat.publisher_public.map(|key| format!("{key:x}")),
                claimed: seat.claimed,
                name: seat.name,
                name_conflict: seat.name_conflict,
            })
            .collect();
        let bitcoin_review_complete = candidate.is_some_and(|c| {
            member_seats.len() == c.members.len()
                && member_seats.iter().all(|seat| seat.bitcoin_key.is_some())
        });
        mark_snapshot!("members");
        let mut projected = BrowserTableSnapshot {
            storage_pending: opening,
            table_name: self.member.name().to_owned(),
            initial_member_name: self.context.initial_member_name.clone(),
            member_seats,
            formation: BrowserTableFormationProgress {
                frost: {
                    {
                        negotiation
                            .as_ref()
                            .and_then(|r| r.frost.as_ref())
                            .map(|r| {
                                frost::formation_progress(r, self.member.frost_policy().is_some())
                            })
                    }
                },
                stage,
                claimed_seats: count_u32(self.member.joined_seat_count()),
                complete_roster: snapshot.draft.is_some(),
                approvals: match snapshot.wave {
                    Wave::Approving { approvals, .. } => Some(count_u32(approvals)),
                    Wave::Formed => Some(count_u32(self.context.identity.members)),
                    _ => None,
                },
                own_join_saved: self.context.identity.my_slot != 0
                    && self.member.own_claim_id().is_some(),
                own_approval_saved: self.member.own_approval_saved(),
                candidate_id: negotiation
                    .as_ref()
                    .and_then(|r| r.candidate.as_ref())
                    .map(|c| hex(&c.id())),
                can_approve: bitcoin_review_complete
                    && negotiation.as_ref().is_some_and(|r| {
                        r.admitted
                            && !r.decided
                            && matches!(r.outcome, roundtable::table::negotiation::Outcome::Pending)
                    }),
                can_reject: negotiation.as_ref().is_some_and(|r| {
                    !r.decided
                        && matches!(r.outcome, roundtable::table::negotiation::Outcome::Pending)
                }),
                policy_summary: negotiation
                    .as_ref()
                    .and_then(|r| r.candidate.as_ref())
                    .map(|_| match self.context.wallet_kind {
                        BrowserTableWalletKind::Musig2 => format!(
                            "{} of {} signatures · Taproot · MuSig2",
                            self.context.identity.threshold, self.context.identity.members
                        ),
                        BrowserTableWalletKind::Frost => format!(
                            "{} of {} signatures · Taproot · FROST",
                            self.context.identity.threshold, self.context.identity.members
                        ),
                        BrowserTableWalletKind::ScriptMultisig => format!(
                            "{} of {} signatures · Native SegWit",
                            self.context.identity.threshold, self.context.identity.members
                        ),
                        BrowserTableWalletKind::PostQuantum => format!(
                            "{} of {} signatures · P2MR · SHRINCS",
                            self.context.identity.threshold, self.context.identity.members
                        ),
                    }),
                own_claim_id: self.member.own_claim_id().map(|id| hex(&id)),
                shareable_seats: self
                    .member
                    .shareable_seats()
                    .into_iter()
                    .map(u32::from)
                    .collect(),
                failure,
                incompatibility: negotiation
                    .as_ref()
                    .and_then(|r| r.incompatibility)
                    .map(|r| {
                        use roundtable::table::negotiation::Incompatibility as I;
                        use BrowserTableFormationIncompatibility as F;
                        match r {
                            I::PolicyChoice => F::PolicyChoice,
                            I::OwnKeyMismatch => F::OwnKeyMismatch,
                            I::Chain => F::Chain,
                            I::UnsupportedPolicy => F::UnsupportedPolicy,
                            I::ScriptMismatch => F::ScriptMismatch,
                        }
                    }),
                replay_evidence_complete: delivery.replay_evidence_complete,
                retained_artifacts: count_u32(delivery.retained_artifacts),
                repair_generation: delivery.repair_generation,
                repair_acknowledged: delivery.repair_acknowledged,
                delivery: success_delivery,
            },
            execution: BrowserTableExecution {
                relay_active: recovery_duty
                    || phase == BrowserTablePhase::Formed
                    || (!matches!(
                        phase,
                        BrowserTablePhase::Stopped | BrowserTablePhase::Canceled
                    ))
,
                service_eligible: recovery_service
                    || wallet_service
                    || delivery.service_eligible,
                service_deadline_unix: if wallet_service {
                    wallet_deadline
                        .into_iter()
                        .chain(
                            delivery
                                .service_deadline
                                .filter(|_| delivery.service_eligible),
                        )
                        .chain(
                            negotiation
                                .as_ref()
                                .filter(|_| recovery_service)
                                .map(|r| r.service_deadline),
                        )
                        .max()
                } else {
                    service_deadline
                        .into_iter()
                        .chain(
                            negotiation
                                .as_ref()
                                .filter(|_| recovery_service)
                                .map(|r| r.service_deadline),
                        )
                        .min()
                },
                next_wake_unix: [
                    service_deadline.filter(|deadline| *deadline > self.execution_now),
                    wallet_deadline,
                    delivery.next_wake,
                    snapshot.work.next_wakeup_unix,
                    negotiation
                        .as_ref()
                        .filter(|_| recovery_duty)
                        .and_then(|r| r.next_wake),
                ]
                .into_iter()
                .flatten()
                .min(),
                retry_available: delivery.retry_available,
            },
            revision: self.revision,
            phase,
            certified: self.member.is_certified(),
            canceled_seat: negotiated_refusal.as_ref().map(|proof| u32::from(proof.seat()) + 1),
            cancellation_id: negotiated_refusal.as_ref().map(|proof| hex(&proof.id())),
            threshold: u32::from(self.context.identity.threshold),
            participant_count: count_u32(self.context.identity.members),
            wallet_kind: self.context.wallet_kind,
            my_slot: u32::from(self.context.identity.my_slot),
            admitted_join_count: admitted,
            wallet_id: hex(&self.context.identity.wallet_id),
            transport_kind: roundtable::ROUNDTABLE_KIND,
            publisher_public: format!("{:x}", self.member.publisher_public()),
            seal_public: format!("{:x}", self.member.seal_public()),
            publisher_roster: self
                .member
                .publisher_roster()
                .iter()
                .map(|key| format!("{key:x}"))
                .collect(),
            draft_commitment: snapshot.draft.map(|draft| hex(&draft)),
            external_descriptor_checksum: self.wallet_facts.external_checksum.clone(),
            internal_descriptor_checksum: self.wallet_facts.internal_checksum.clone(),
            receive_address: snapshot.address,
            confirmed_balance_sat: self.wallet_facts.confirmed,
            pending_balance_sat: self.wallet_facts.pending,
            transactions: self.wallet_facts.transactions.clone(),
            relay_count: count_u32(snapshot.relays),
            relays_down: count_u32(snapshot.relays_down),
            relays_refused: count_u32(snapshot.relays_refused),
            relay_diagnostics: relay_diagnostics::relay_diagnostics_projection(
                self.member.relay_diagnostics(),
            ),
            owed_wraps: count_u32(snapshot.owed_wraps),
            backend_health: self.backend_health,
            relay_retry_at: [
                snapshot.work.next_wakeup_unix,
                snapshot.maintenance.next_action_at,
            ]
            .into_iter()
            .flatten()
            .min(),
            maintenance: maintenance_projection(&snapshot.maintenance),
            publication_refused: snapshot.work.blocked_publications > 0,
            send_waiting_seats: self.send_waiting_seats(opening),
            sent_unlisted: self.sent_unlisted(),
            post_quantum,
            post_quantum_keys_pending: self.member.own_p2mr_keys_pending(),
            wallet_look_wanted: self.p2mr_wallet_look_wanted(),
            work: BrowserTableWork {
                signing_continuation_ready: !opening && self.signing_continuation_ready(),
                public_inbox_continuation_ready: !opening
                    && self.member.public_inbox_continuation_ready(),
                formation: !matches!(
                    phase,
                    BrowserTablePhase::Formed
                        | BrowserTablePhase::Stopped
                        | BrowserTablePhase::Canceled
                ) && snapshot.work.blocked_publications == 0,
                publication: snapshot.work.pending_publications > 0,
                broadcast,
                retry_at: [snapshot.work.next_wakeup_unix, self.chain_retry_at]
                    .into_iter()
                    .flatten()
                    .min(),
            },
            motions: self.motions.clone(),
        };
        mark_snapshot!("projection");
        if defer_proposal_rows {
            for motion in &mut projected.motions {
                motion.needs_review = false;
                motion.needs_resume = false;
                // The rows wait for work the table owes first and are not current.
                // A Tally approval on offer in them stays on offer, as above.
                match &mut motion.tally {
                    Some(tally) => tally.lapse(),
                    None => motion.can_sign = false,
                }
            }
        }
        if opening {
            projected.formation.can_approve = false;
            projected.formation.can_reject = false;
            for motion in &mut projected.motions {
                motion.can_sign = false;
            }
            let wake = self.execution_now.saturating_add(1);
            projected.execution.next_wake_unix = Some(
                projected
                    .execution
                    .next_wake_unix
                    .map_or(wake, |old| old.min(wake)),
            );
        }
        self.advisory_snapshot = Some(projected.clone());
        mark_snapshot!("publish");
        Ok(projected)
    }
}

fn header_digest(header: &roundtable::motion::header::Header) -> String {
    let mut hash = sha256::Hash::engine();
    hash.input(b"MDK/AndroidMotionHeader/v1");
    hash.input(&header.txid.to_byte_array());
    hash.input(&[header.proposer_slot]);
    hash.input(&(header.memo.len() as u64).to_be_bytes());
    hash.input(header.memo.as_bytes());
    match header.replaces {
        Some(txid) => {
            hash.input(&[1]);
            hash.input(&txid.to_byte_array());
        }
        None => hash.input(&[0]),
    }
    hex(&sha256::Hash::from_engine(hash).to_byte_array())
}

fn maintenance_projection(
    maintenance: &roundtable::table::republication::MaintenanceSnapshot,
) -> BrowserTableMaintenance {
    use roundtable::table::republication::MaintenanceOutcome;
    BrowserTableMaintenance {
        policy_id: maintenance.policy_id.to_owned(),
        retained: count_u32(maintenance.retained),
        pending_generations: count_u32(maintenance.pending_generations),
        next_action_at: maintenance.next_action_at,
        generated: maintenance.generated,
        acknowledged: maintenance.acknowledged,
        expired: maintenance.expired,
        receipts: maintenance
            .receipts
            .iter()
            .map(|receipt| BrowserTableMaintenanceReceipt {
                generation: receipt.generation,
                logical_id: hex(&receipt.logical_id),
                author: format!("{:x}", receipt.author),
                txid: receipt.txid.to_string(),
                event_id: hex(&receipt.event_id),
                enqueued_at: receipt.enqueued_at,
                relay_count: receipt.relay_count,
                acknowledged_mask: receipt.acknowledged_mask,
                outcome: match receipt.outcome {
                    MaintenanceOutcome::Pending => BrowserTableMaintenanceOutcome::Pending,
                    MaintenanceOutcome::Acknowledged => {
                        BrowserTableMaintenanceOutcome::Acknowledged
                    }
                    MaintenanceOutcome::Expired => BrowserTableMaintenanceOutcome::Expired,
                },
                completed_at: receipt.completed_at,
            })
            .collect(),
    }
}

fn count_u32(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

fn parse_txid(value: &str) -> Result<Txid, BrowserError> {
    let txid = Txid::from_str(value).map_err(|_| invalid("transaction identifier is invalid"))?;
    if txid.to_string() != value {
        return Err(invalid("transaction identifier is not canonical"));
    }
    Ok(txid)
}

fn validate_relays(relays: &[String]) -> Result<(), BrowserError> {
    if relays.is_empty() || relays.len() > 4 {
        return Err(invalid("one through four relay URLs are required"));
    }
    let mut seen = std::collections::BTreeSet::new();
    for relay in relays {
        if !seen.insert(relay)
            || relay.len() > 512
            || !(relay.starts_with("wss://")
                || relay.starts_with("ws://127.0.0.1:")
                || relay.starts_with("ws://[::1]:"))
        {
            return Err(invalid(
                "relay URL is outside the explicit TLS or local development profile",
            ));
        }
    }
    Ok(())
}

/// Script-multisig application profile: today's create chips.
fn supports_app_quorum(members: usize, threshold: u16) -> bool {
    matches!((members, threshold), (2, 2) | (3, 2) | (5, 3))
}

fn supports_musig2_quorum(members: usize, threshold: u16) -> bool {
    matches!((members, threshold), (2, 2) | (3, 3) | (5, 5))
}

fn supports_session_quorum(kind: BrowserTableWalletKind, members: usize, threshold: u16) -> bool {
    match kind {
        BrowserTableWalletKind::ScriptMultisig => supports_app_quorum(members, threshold),
        BrowserTableWalletKind::Musig2 => supports_musig2_quorum(members, threshold),
        BrowserTableWalletKind::Frost => {
            browser_table_frost_available()
                && matches!((members, threshold), (2, 2) | (3, 2) | (5, 3))
        }
        // `docs/post-quantum-multisig.md` §6.1.
        BrowserTableWalletKind::PostQuantum => {
            matches!((members, threshold), (2, 2) | (3, 2) | (5, 3))
        }
    }
}

fn supports_known_quorum(members: usize, threshold: u16) -> bool {
    supports_app_quorum(members, threshold) || supports_musig2_quorum(members, threshold)
}

fn session_choice(kind: BrowserTableWalletKind) -> Choice {
    match kind {
        BrowserTableWalletKind::ScriptMultisig => Choice::P2wshHd,
        BrowserTableWalletKind::Musig2 => Choice::Musig2Tally,
        BrowserTableWalletKind::Frost => Choice::FrostTally,
        BrowserTableWalletKind::PostQuantum => Choice::P2mrShrincs,
    }
}

fn invitation_wallet_kind(invitation: &Invitation) -> Result<BrowserTableWalletKind, BrowserError> {
    let invitation = invitation.negotiated();
    let intent = invitation.intent.intent().map_err(core_error)?;
    Ok(match intent.choice {
        Choice::P2wshHd => BrowserTableWalletKind::ScriptMultisig,
        Choice::Musig2Tally => BrowserTableWalletKind::Musig2,
        Choice::FrostTally => BrowserTableWalletKind::Frost,
        Choice::P2mrShrincs => BrowserTableWalletKind::PostQuantum,
    })
}

fn validate_initial_member_name(name: Option<&str>) -> Result<(), BrowserError> {
    if let Some(name) = name {
        validate_member_name(name)
            .map_err(|_| invalid("member name is empty, too long, or unprintable"))?;
    }
    Ok(())
}

fn encode_context(context: &SessionContext) -> Result<Zeroizing<Vec<u8>>, BrowserError> {
    let mut encoder = minicbor::Encoder::new(Vec::new());
    let identity = &context.identity;
    let network = mobile_network(identity.network)?;
    let members = u32::try_from(identity.members)
        .map_err(|_| invalid("member count exceeds its encoding"))?;
    encoder
        .array(14)
        .and_then(|e| e.u8(7))
        .and_then(|e| e.bytes(&identity.session_id))
        .and_then(|e| e.bytes(&identity.wallet_id))
        .and_then(|e| {
            e.u8(match network {
                BrowserNetwork::Regtest => 0,
                BrowserNetwork::Signet => 1,
                BrowserNetwork::Mutinynet => 2,
                // A new code: the codes of existing contexts do not change.
                BrowserNetwork::Shrincsnet => 3,
            })
        })
        .and_then(|e| e.u32(members))
        .and_then(|e| e.u16(identity.threshold))
        .and_then(|e| e.u8(identity.my_slot))
        .and_then(|e| e.u64(identity.table_created))
        .and_then(|e| e.str(&context.name))
        .map_err(core_error)?;
    for relays in [context.relay_sets.formation(), context.relay_sets.wallet()] {
        encoder.array(relays.len() as u64).map_err(core_error)?;
        for relay in relays {
            encoder.str(relay).map_err(core_error)?;
        }
    }
    match &context.invitation {
        Some(bytes) => {
            encoder.bytes(bytes).map_err(core_error)?;
        }
        None => {
            encoder.null().map_err(core_error)?;
        }
    }
    encode_optional_string(&mut encoder, context.initial_member_name.as_deref())?;
    encoder
        .u8(match context.wallet_kind {
            BrowserTableWalletKind::ScriptMultisig => 0,
            BrowserTableWalletKind::Musig2 => 1,
            BrowserTableWalletKind::Frost => 2,
            BrowserTableWalletKind::PostQuantum => 3,
        })
        .map_err(core_error)?;
    Ok(Zeroizing::new(encoder.into_writer()))
}

fn decode_context(bytes: &[u8]) -> Result<SessionContext, BrowserError> {
    let mut decoder = minicbor::Decoder::new(bytes);
    let shape = (
        decoder.array().map_err(core_error)?,
        decoder.u8().map_err(core_error)?,
    );
    if shape != (Some(14), 7) {
        return Err(invalid("session context format is invalid"));
    }
    let session_id = decoder
        .bytes()
        .map_err(core_error)?
        .try_into()
        .map_err(core_error)?;
    let wallet_id = decoder
        .bytes()
        .map_err(core_error)?
        .try_into()
        .map_err(core_error)?;
    let network = match decoder.u8().map_err(core_error)? {
        0 => roundtable::Network::Regtest,
        1 => roundtable::Network::Signet,
        2 => roundtable::Network::Mutinynet,
        3 => roundtable::Network::Shrincsnet,
        _ => return Err(invalid("session network is invalid")),
    };
    let members = decoder.u32().map_err(core_error)? as usize;
    let threshold = decoder.u16().map_err(core_error)?;
    let my_slot = decoder.u8().map_err(core_error)?;
    let table_created = decoder.u64().map_err(core_error)?;
    let name = decoder.str().map_err(core_error)?.to_owned();
    if usize::from(my_slot) >= members {
        return Err(invalid("session profile is invalid"));
    }
    validate_table_name(&name).map_err(|_| invalid("session table name is invalid"))?;
    let formation = decode_relay_list(&mut decoder)?;
    let wallet = decode_relay_list(&mut decoder)?;
    let relay_sets = RelaySets::new(formation, wallet).map_err(core_error)?;
    let invitation = if decoder.datatype().map_err(core_error)? == minicbor::data::Type::Null {
        decoder.null().map_err(core_error)?;
        None
    } else {
        Some(decoder.bytes().map_err(core_error)?.to_vec())
    };
    let initial_member_name = decode_optional_string(&mut decoder)?;
    validate_initial_member_name(initial_member_name.as_deref())?;
    let wallet_kind = match decoder.u8().map_err(core_error)? {
        0 => BrowserTableWalletKind::ScriptMultisig,
        1 => BrowserTableWalletKind::Musig2,
        2 if browser_table_frost_available() => BrowserTableWalletKind::Frost,
        3 => BrowserTableWalletKind::PostQuantum,
        _ => return Err(invalid("session wallet type is invalid")),
    };
    if !supports_session_quorum(wallet_kind, members, threshold) {
        return Err(invalid("session profile is invalid"));
    }
    // Post-quantum tables run on Shrincsnet, or on regtest for tests; no other type does
    // on Shrincsnet.
    if (wallet_kind == BrowserTableWalletKind::PostQuantum)
        != matches!(network, roundtable::Network::Shrincsnet)
        && network != roundtable::Network::Regtest
    {
        return Err(invalid("session wallet type does not run on its network"));
    }
    // Restored members reopen from their authenticated formation archive and
    // no longer need the private invitation. `construct` revalidates the
    // retained participant and its custody binding before opening the wallet.
    if decoder.position() != bytes.len() || (my_slot == 0 && invitation.is_some()) {
        return Err(invalid("session context is inconsistent"));
    }
    // The retained routing must match the same signed invitation used to join.
    if let Some(bytes) = &invitation {
        let invitation = Invitation::decode(bytes).map_err(core_error)?;
        if invitation.relay_sets() != &relay_sets {
            return Err(invalid("session relay sets differ from the invitation"));
        }
        if invitation.name() != name {
            return Err(invalid("session table name differs from the invitation"));
        }
    }
    Ok(SessionContext {
        identity: Identity {
            session_id,
            wallet_id,
            network,
            members,
            threshold,
            my_slot,
            table_created,
        },
        relay_sets,
        invitation,
        name,
        initial_member_name,
        wallet_kind,
    })
}

fn encode_optional_string(
    e: &mut minicbor::Encoder<Vec<u8>>,
    value: Option<&str>,
) -> Result<(), BrowserError> {
    if let Some(value) = value {
        e.str(value).map_err(core_error)?;
    } else {
        e.null().map_err(core_error)?;
    }
    Ok(())
}

fn decode_optional_string(d: &mut minicbor::Decoder<'_>) -> Result<Option<String>, BrowserError> {
    if d.datatype().map_err(core_error)? == minicbor::data::Type::Null {
        d.null().map_err(core_error)?;
        Ok(None)
    } else {
        Ok(Some(d.str().map_err(core_error)?.to_owned()))
    }
}

fn decode_relay_list(decoder: &mut minicbor::Decoder<'_>) -> Result<Vec<String>, BrowserError> {
    let count = decoder
        .array()
        .map_err(core_error)?
        .filter(|count| (1..=4).contains(count))
        .ok_or_else(|| invalid("relay context is invalid"))?;
    let mut relays = Vec::with_capacity(usize::try_from(count).map_err(core_error)?);
    for _ in 0..count {
        relays.push(decoder.str().map_err(core_error)?.to_owned());
    }
    validate_relays(&relays)?;
    Ok(relays)
}

fn read_context(home: &Path, custody: &Custody) -> Result<SessionContext, BrowserError> {
    let path = home.join(METADATA_FILE);
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(
            i32::try_from(crate::wallet::os::rfs::OFlags::NOFOLLOW.bits())
                .map_err(|_| invalid("host file flags are unsupported"))?,
        )
        .open(path)
        .map_err(|_| invalid("session context is unavailable"))?;
    let metadata = file
        .metadata()
        .map_err(|_| invalid("session context is unreadable"))?;
    if !metadata.is_file()
        || metadata.len() == 0
        || metadata.len() > MAX_CONTEXT_BYTES as u64
        || metadata.permissions().mode() & 0o077 != 0
        || metadata.nlink() != 1
        || metadata.uid() != crate::wallet::os::geteuid().as_raw()
    {
        return Err(invalid("session context is not a private bounded file"));
    }
    let mut ciphertext = Vec::new();
    Read::by_ref(&mut file)
        .take(MAX_CONTEXT_BYTES as u64 + 1)
        .read_to_end(&mut ciphertext)
        .map_err(|_| invalid("session context is unreadable"))?;
    if ciphertext.len() as u64 != metadata.len() {
        return Err(invalid("session context changed while reading"));
    }
    let key = roundtable::crypto::nip44::ConversationKey::from_bytes(
        custody.derive(b"context-encryption"),
    );
    let plaintext =
        Zeroizing::new(roundtable::crypto::nip44::decrypt(&key, &ciphertext).map_err(core_error)?);
    let context = decode_context(&plaintext)?;

    Ok(context)
}

fn write_context(
    home: &Path,
    custody: &Custody,
    context: &SessionContext,
) -> Result<(), BrowserError> {
    let plaintext = encode_context(context)?;
    let mut nonce = [0_u8; 32];
    roundtable::entropy::fill(&mut nonce).map_err(|_| invalid("system entropy is unavailable"))?;
    let key = roundtable::crypto::nip44::ConversationKey::from_bytes(
        custody.derive(b"context-encryption"),
    );
    let ciphertext =
        roundtable::crypto::nip44::encrypt(&key, &plaintext, &nonce).map_err(core_error)?;
    let temporary = home.join(format!(
        "{}{}.tmp",
        table_home::CONTEXT_TEMP_PREFIX,
        hex(&nonce[..12])
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)
        .map_err(|_| invalid("session context cannot be created"))?;
    let result = (|| {
        file.write_all(&ciphertext)
            .and_then(|()| file.sync_all())
            .map_err(|_| invalid("session context cannot be persisted"))?;
        rfs::renameat_with(
            rfs::CWD,
            &temporary,
            rfs::CWD,
            home.join(METADATA_FILE),
            rfs::RenameFlags::NOREPLACE,
        )
        .map_err(|_| invalid("session context already exists or cannot be published"))?;
        File::open(home)
            .and_then(|directory| directory.sync_all())
            .map_err(|_| invalid("session directory cannot be persisted"))
    })();
    let _ = crate::wallet::os::fs::remove_file(&temporary);
    result
}

/// The OS wall clock used by the bounded native courier turn.
struct WallClock;
impl Clock for WallClock {
    fn now_unix(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |value| value.as_secs())
    }
}

struct Custody {
    bytes: Zeroizing<[u8; CUSTODY_BYTES]>,
}

impl Custody {
    /// The browser's page deposits the custody key and passes its handle where
    /// the native app passes the read end of a pipe (`crate::wallet::host_handles`).
    /// The deposit is consumed, as a pipe's contents are, and must be exactly
    /// the key, as the pipe must.

    fn from_fd(handle: i32) -> Result<Self, BrowserError> {
        let deposited = crate::wallet::host_handles::take_custody(handle)
            .map_err(|()| invalid("custody must arrive as a deposited custody handle"))?;
        if deposited.len() != CUSTODY_BYTES {
            return Err(invalid("custody pipe has an invalid length"));
        }
        let mut bytes = Zeroizing::new([0; CUSTODY_BYTES]);
        bytes.copy_from_slice(&deposited);
        seeded_custody::parse(&bytes)?;
        Ok(Self { bytes })
    }

    fn derive(&self, domain: &[u8]) -> [u8; 32] {
        seeded_custody::derive(&self.bytes, domain)
    }

    fn hmac_store_key(&self) -> Zeroizing<Vec<u8>> {
        seeded_custody::hmac_store_key(&self.bytes)
    }

    fn seal(&self) -> SecretKey {
        let mut candidate = Zeroizing::new(self.derive(b"seal"));
        loop {
            if let Ok(key) = SecretKey::from_slice(candidate.as_ref()) {
                return key;
            }
            *candidate = sha256::Hash::hash(candidate.as_ref()).to_byte_array();
        }
    }

    fn account_parts(
        &self,
        network: BrowserNetwork,
    ) -> Result<(Fingerprint, DerivationPath, Xpriv), BrowserError> {
        let seed = seeded_custody::account_master_seed(&self.bytes)?;
        let mut master = Xpriv::new_master(network.bitcoin(), seed.as_ref())
            .map_err(|_| invalid("account derivation failed"))?;
        let secp = Secp256k1::new();
        let fingerprint = master.fingerprint(&secp);
        let path = DerivationPath::from_str("m/48'/1'/0'/2'")
            .map_err(|_| invalid("account path failed"))?;
        let account = master
            .derive_priv(&secp, &path)
            .map_err(|_| invalid("account derivation failed"));
        master.private_key.non_secure_erase();
        Ok((fingerprint, path, account?))
    }

    fn account(&self, network: BrowserNetwork) -> Result<AccountKey, BrowserError> {
        let (fingerprint, path, xpriv) = self.account_parts(network)?;
        Ok(AccountKey::with_wallet(
            fingerprint,
            path,
            bdk_wallet::bitcoin::bip32::Xpub::from_priv(&Secp256k1::new(), &xpriv),
            Arc::new(super::signers::musig2::Account(xpriv.private_key)),
        ))
    }
}

fn invalid(message: &str) -> BrowserError {
    BrowserError::invalid(message)
}
fn storage_deferred() -> BrowserError {
    BrowserError::Execution {
        status: crate::wallet::BrowserExecutionStatus::Deferred,
        details: "protocol storage completion is pending".into(),
    }
}
#[track_caller]
fn core_error<T: 'static>(error: T) -> BrowserError {
    use roundtable::{
        store::LedgerError,
        table::member::{DriveError, SpendError},
    };
    let error = &error as &dyn std::any::Any;
    // Recognize typed wait conditions only. No provider/error prose crosses
    // this adapter, and independent ReopenRequired failures remain refusals.
    if matches!(
        error.downcast_ref::<LedgerError>(),
        Some(LedgerError::Pending)
    ) || matches!(
        error.downcast_ref::<SpendError>(),
        Some(SpendError::Store(LedgerError::Pending))
    ) || matches!(
        error.downcast_ref::<DriveError>(),
        Some(DriveError::Ledger(LedgerError::Pending))
    ) {
        return storage_deferred();
    }
    // Closed classifications only. Generic/provider errors are deliberately
    // opaque; never format their Debug/Display payloads or type names.
    let reason = if let Some(error) = error.downcast_ref::<SpendError>() {
        spend_reason(*error)
    } else if let Some(error) = error.downcast_ref::<LedgerError>() {
        spend_reason(SpendError::Store(*error))
    } else if let Some(error) = error.downcast_ref::<DriveError>() {
        match error {
            DriveError::Ledger(error) => spend_reason(SpendError::Store(*error)),
            DriveError::Build(_) => "drive_build",
            DriveError::Seal => "drive_seal",
            DriveError::InvalidArtifact => "drive_body",
        }
    } else {
        "other"
    };

    let reason = if let Some(error) = error.downcast_ref::<roundtable::table::tally_chain::Error>()
    {
        use roundtable::table::tally_chain::Error;
        match error {
            Error::Unavailable => "chain_unavailable",
            Error::Stale => "chain_stale",
            Error::Changed => "chain_changed",
            Error::WrongNetwork => "chain_wrong_network",
            Error::UnsupportedNetwork => "chain_unsupported_network",
            Error::Bounds => "chain_bounds",
            Error::Binding => "chain_binding",
            Error::CreationBlock => "chain_creation_block",
            Error::Expired => "chain_expired",
            Error::NamingMargin => "chain_naming_margin",
        }
    } else {
        reason
    };
    #[cfg(debug_assertions)]
    if std::env::var_os("MDK_TALLY_TRACE").is_some() {
        let site = std::panic::Location::caller();
        eprintln!(
            "Tally native refused: reason={reason} site={}:{}",
            site.file().rsplit('/').next().unwrap_or("unknown"),
            site.line()
        );
    }
    let details = if reason == "other" {
        "RoundTable member refused the operation".into()
    } else {
        format!("member.{reason}")
    };
    BrowserError::Protocol { details }
}

/// Preparation failures cross the boundary as closed codes, never as error
/// payloads that may contain keys, scripts, transaction bytes, or paths.
#[derive(Clone, Copy)]
enum PrepareStage {
    SyncWallet,
    WalletOpen,
    ReservedInputs,
    BuildCandidate,
    CommitCandidate,
    ReviewPayment,
    PaymentProjection,
    ProjectMotions,
}

fn prepare_code(stage: PrepareStage, reason: &'static str) -> String {
    let stage = match stage {
        PrepareStage::SyncWallet => "sync_wallet",
        PrepareStage::WalletOpen => "wallet_open",
        PrepareStage::ReservedInputs => "reserved_inputs",
        PrepareStage::BuildCandidate => "build_candidate",
        PrepareStage::CommitCandidate => "commit_candidate",
        PrepareStage::ReviewPayment => "review_payment",
        PrepareStage::PaymentProjection => "payment_projection",
        PrepareStage::ProjectMotions => "project_motions",
    };
    format!("prepare.{stage}.{reason}")
}

fn prepare_mobile_error(stage: PrepareStage, error: BrowserError) -> BrowserError {
    match error {
        BrowserError::InvalidInput { .. }
        | BrowserError::RecoveryCustodyMismatch { .. }
        | BrowserError::WrongRoundtableFile { .. } => {
            invalid(&prepare_code(stage, "invalid_input"))
        }
        BrowserError::Database { details } => {
            let reason = if matches!(
                details.as_str(),
                "wallet changed while loading a mutation candidate; retry the operation"
                    | "wallet changed before the mutation could commit; retry the operation"
            ) {
                "wallet_revision_changed"
            } else {
                "database"
            };
            BrowserError::Database {
                details: prepare_code(stage, reason),
            }
        }
        BrowserError::Protocol { .. } => BrowserError::Protocol {
            details: prepare_code(stage, "protocol"),
        },
        BrowserError::UnsupportedProfile { .. } => BrowserError::UnsupportedProfile {
            profile: prepare_code(stage, "unsupported_profile"),
            capability: "payment_preparation".to_owned(),
        },
        BrowserError::Signing { .. } => BrowserError::Signing {
            details: prepare_code(stage, "signing"),
        },
        BrowserError::Electrum { .. } => BrowserError::Electrum {
            details: prepare_code(stage, "electrum"),
        },
        error @ BrowserError::Execution { .. } => error,
        BrowserError::Internal { .. } => BrowserError::Internal {
            details: prepare_code(stage, "internal"),
        },
    }
}

fn spend_reason(error: roundtable::table::member::SpendError) -> &'static str {
    use roundtable::store::LedgerError;
    use roundtable::table::member::SpendError;
    match error {
        SpendError::NotFormed => "not_formed",
        SpendError::NoSuchMotion => "no_such_motion",
        SpendError::UnknownInput => "unknown_input",
        SpendError::InvalidPayment => "invalid_payment",
        SpendError::ReviewChanged => "review_changed",
        SpendError::StaleChain => "stale_chain",
        SpendError::InputsUnavailable => "inputs_unavailable",
        SpendError::ReplacementUnsupported => "replacement_unsupported",
        SpendError::TooLarge => "too_large",
        SpendError::Signing => "signing",

        SpendError::SigningUnnecessary => "signing_unnecessary",
        SpendError::SigningRouteBlocked => "signing_route_blocked",
        SpendError::SigningDataNotReady(state) => {
            use roundtable::table::member::TallyProposalReadiness as R;
            match state {
                R::Ready => "signing_data_changed",
                R::Checking => "signing_data_checking",
                R::InsufficientSupply => "signing_data_insufficient",
                R::EvidenceUnavailable => "signing_data_evidence_unavailable",
                R::ChainUnavailable => "signing_data_chain_unavailable",
                R::StorageUnavailable => "signing_data_storage_unavailable",
                R::CapacityUnavailable => "signing_data_capacity_unavailable",
                R::RecoveryRequired => "signing_data_recovery_required",

            }
        }
        SpendError::ProposalLimit => "proposal_limit",
        SpendError::Store(error) => match error {
            LedgerError::NoSuchMotion => "store_no_such_motion",
            LedgerError::Undurable => "store_undurable",
            LedgerError::LatchRefused => "store_latch_refused",
            LedgerError::ContextMismatch => "store_context_mismatch",
            LedgerError::Capacity => "store_capacity",
            LedgerError::Pending => "store_pending",
            LedgerError::ReopenRequired => "store_reopen_required",
            LedgerError::Log(_) => "store_log",
            LedgerError::Io => "store_io",
            LedgerError::StaleProposal => "proposal_changed",
            LedgerError::ProposalClosed => "proposal_closed",
            LedgerError::ProposalIneligible => "proposal_ineligible",
        },
    }
}

fn prepare_spend_error(
    stage: PrepareStage,
    error: roundtable::table::member::SpendError,
) -> BrowserError {
    if matches!(
        error,
        roundtable::table::member::SpendError::Store(roundtable::store::LedgerError::Pending)
    ) {
        return storage_deferred();
    }
    BrowserError::Protocol {
        details: prepare_code(stage, spend_reason(error)),
    }
}

fn approve_spend_error(error: roundtable::table::member::SpendError) -> BrowserError {
    if matches!(
        error,
        roundtable::table::member::SpendError::Store(roundtable::store::LedgerError::Pending)
    ) {
        return storage_deferred();
    }
    BrowserError::protocol(&format!("approve.{}", spend_reason(error)))
}

// Keep this owned error adapter directly usable by Result::map_err; no provider prose escapes.
#[allow(clippy::needless_pass_by_value)]
fn prepare_build_error(error: bdk_wallet::error::CreateTxError) -> BrowserError {
    use bdk_wallet::error::CreateTxError;
    let reason = match error {
        CreateTxError::Descriptor(_) => "descriptor",
        CreateTxError::Policy(_) => "policy",
        CreateTxError::SpendingPolicyRequired(_) => "spending_policy_required",
        CreateTxError::Version0 => "version_zero",
        CreateTxError::Version1Csv => "version_one_csv",
        CreateTxError::LockTime { .. } => "lock_time",
        CreateTxError::RbfSequenceCsv { .. } => "rbf_sequence_csv",
        CreateTxError::FeeTooLow { .. } => "fee_too_low",
        CreateTxError::FeeRateTooLow { .. } => "fee_rate_too_low",
        CreateTxError::NoUtxosSelected => "no_utxos_selected",
        CreateTxError::OutputBelowDustLimit(_) => "output_below_dust_limit",
        CreateTxError::CoinSelection(_) => "coin_selection",
        CreateTxError::NoRecipients => "no_recipients",
        CreateTxError::Psbt(_) => "psbt",
        CreateTxError::MissingKeyOrigin(_) => "missing_key_origin",
        CreateTxError::UnknownUtxo => "unknown_utxo",
        CreateTxError::MissingNonWitnessUtxo(_) => "missing_non_witness_utxo",
        CreateTxError::MiniscriptPsbt(_) => "miniscript_psbt",
    };
    invalid(&prepare_code(PrepareStage::BuildCandidate, reason))
}

fn hex(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"0123456789abcdef";
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        result.push(char::from(ALPHABET[usize::from(byte >> 4)]));
        result.push(char::from(ALPHABET[usize::from(byte & 15)]));
    }
    result
}

/// Bind every table in this app profile to one shared descriptor ownership registry.
/// The immutable local binding is established before creating or reopening custody.

pub fn browser_table_bind_wallet_registry(
    home_directory: String,
    registry_directory: String,
) -> Result<(), BrowserError> {
    let home = private_home(&home_directory)?;
    let registry = private_home(&registry_directory)?;
    let raw = registry
        .to_str()
        .ok_or_else(|| invalid("wallet registry path is invalid"))?
        .as_bytes();
    if raw.len() as u64 > table_home::MAX_REGISTRY_BYTES {
        return Err(invalid("wallet registry path is too long"));
    }
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(home.join(table_home::WALLET_REGISTRY))
    {
        Ok(mut file) => {
            file.write_all(raw)
                .and_then(|()| file.sync_all())
                .map_err(core_error)?;
            File::open(&home)
                .and_then(|f| f.sync_all())
                .map_err(core_error)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            if read_wallet_registry(&home)? != registry {
                return Err(invalid("wallet registry binding differs"));
            }
        }
        Err(e) => return Err(core_error(e)),
    }
    Ok(())
}
fn read_wallet_registry(home: &Path) -> Result<PathBuf, BrowserError> {
    let path = home.join(table_home::WALLET_REGISTRY);

    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(crate::wallet::os::rfs::OFlags::NOFOLLOW.bits() as i32)
        .open(path)
        .map_err(|_| invalid("wallet registry must be bound before opening a table"))?;
    let metadata = file.metadata().map_err(core_error)?;
    if !metadata.is_file()
        || metadata.len() == 0
        || metadata.len() > table_home::MAX_REGISTRY_BYTES
        || metadata.nlink() != 1
        || metadata.permissions().mode() & 0o077 != 0
        || metadata.uid() != crate::wallet::os::geteuid().as_raw()
    {
        return Err(invalid("wallet registry binding is unsuitable"));
    }
    let mut raw = String::new();
    file.read_to_string(&mut raw).map_err(core_error)?;
    private_home(&raw)
}

fn private_home(path: &str) -> Result<PathBuf, BrowserError> {
    let path = Path::new(path);
    let metadata = crate::wallet::os::fs::symlink_metadata(path)
        .map_err(|_| invalid("session home is unavailable"))?;
    if !crate::wallet::os::is_absolute(path)
        || !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(invalid("session home must be a private ordinary directory"));
    }
    crate::wallet::os::fs::canonicalize(path).map_err(|_| invalid("session home is unavailable"))
}

type CapturedAttachment = crate::wallet::host_handles::FileHandle;

fn read_attachment(fd: i32) -> Result<Zeroizing<Vec<u8>>, BrowserError> {
    read_captured_attachment(&regular_fd(fd, false)?)
}

fn write_attachment(fd: i32, bytes: &[u8]) -> Result<(), BrowserError> {
    write_captured_attachment(&regular_fd(fd, true)?, bytes)
}

// The browser's attachments are files the page deposited or will take
// (`crate::wallet::host_handles`), with the same bounds and the same rule that an
// export writes into an empty file. The page reads and saves them; there is no
// owner, link count or mode to check.

fn regular_fd(handle: i32, writing: bool) -> Result<CapturedAttachment, BrowserError> {
    let file = crate::wallet::host_handles::FileHandle::capture(handle, writing)
        .map_err(|()| invalid("attachment descriptor is unavailable"))?;
    validate_attachment(&file, writing)?;
    Ok(file)
}

fn validate_attachment(file: &CapturedAttachment, writing: bool) -> Result<(), BrowserError> {
    let length = file
        .len()
        .map_err(|()| invalid("attachment descriptor is unreadable"))?;
    // The Post-quantum type's own 1 MiB limit is the largest; the exact bound for the file's
    // kind is checked once its first bytes are known.
    if length > MAX_ATTACHMENT_BYTES.max(app_files::MAX_P2MR_FILE_BYTES)
        || (writing && length != 0)
    {
        return Err(invalid("attachment must be a bounded private regular file"));
    }
    Ok(())
}

fn read_captured_attachment(file: &CapturedAttachment) -> Result<Zeroizing<Vec<u8>>, BrowserError> {
    validate_attachment(file, false)?;
    let bytes = file
        .read()
        .map_err(|()| invalid("attachment is unavailable"))?;
    app_files::content_len_for(&bytes, bytes.len() as u64)
        .map_err(|_| invalid("attachment is empty or exceeds its size bound"))?;
    Ok(bytes)
}

fn write_captured_attachment(file: &CapturedAttachment, bytes: &[u8]) -> Result<(), BrowserError> {
    app_files::content_len_for(bytes, bytes.len() as u64)
        .map_err(|_| invalid("attachment exceeds its bound"))?;
    validate_attachment(file, true)?;
    file.write_once(bytes)
        .map_err(|()| invalid("attachment could not be persisted"))
}

fn wallet_material(
    custody: &Custody,
    identity: &Identity,
    profile: &RangedP2wsh,
) -> Result<WalletMaterial, BrowserError> {
    let network = mobile_network(identity.network)?;
    let (_, _, mut account) = custody.account_parts(network)?;
    let signer = Some(Zeroizing::new(account.encode()));
    account.private_key.non_secure_erase();
    let material = WalletMaterial {
        signer,
        network,
        wallet_id: identity.wallet_id,

        external: profile.descriptor(Keychain::External).to_owned(),
        internal: profile.descriptor(Keychain::Internal).to_owned(),
    };
    Ok(material)
}

pub(crate) fn mobile_network(network: roundtable::Network) -> Result<BrowserNetwork, BrowserError> {
    match network {
        roundtable::Network::Regtest => Ok(BrowserNetwork::Regtest),
        roundtable::Network::Signet => Ok(BrowserNetwork::Signet),
        roundtable::Network::Mutinynet => Ok(BrowserNetwork::Mutinynet),
        roundtable::Network::Shrincsnet => Ok(BrowserNetwork::Shrincsnet),
        _ => Err(invalid("unsupported Bitcoin network")),
    }
}

/// Wallet evidence consists only of locally tracked parent transactions and
/// descriptor derivations. Parent outputs remain resolvable after spending.
#[derive(Clone, Default)]
struct LocalWalletView {
    inputs: Arc<BTreeMap<OutPoint, ResolvedInput>>,
    outputs: Arc<BTreeMap<bitcoin::ScriptBuf, (Keychain, u32)>>,
    requested: Arc<Mutex<BTreeSet<OutPoint>>>,
}

impl LocalWalletView {
    fn capture(wallet: Option<&Arc<BrowserWallet>>) -> Result<Self, BrowserError> {
        if let Some(wallet) = wallet {
            let mut state = wallet.lock()?;
            state.refresh_committed()?;
            Self::from_wallet(&state.wallet)
        } else {
            Ok(Self::default())
        }
    }

    fn from_wallet(wallet: &bdk_wallet::Wallet) -> Result<Self, BrowserError> {
        let mut inputs = BTreeMap::new();
        let mut outputs = BTreeMap::new();
        for ((keychain, index), script) in wallet.spk_index().revealed_spks(..) {
            let branch = match keychain {
                KeychainKind::External => Keychain::External,
                KeychainKind::Internal => Keychain::Internal,
            };
            outputs.insert(script.to_owned(), (branch, index));
        }
        for transaction in wallet.tx_graph().full_txs() {
            for (index, txout) in transaction.tx.output.iter().enumerate() {
                if let Some((keychain, derivation_index)) =
                    wallet.derivation_of_spk(txout.script_pubkey.clone())
                {
                    let outpoint = OutPoint::new(
                        transaction.txid,
                        u32::try_from(index)
                            .map_err(|_| invalid("wallet transaction has too many outputs"))?,
                    );
                    inputs.insert(
                        outpoint,
                        ResolvedInput {
                            outpoint,
                            txout: txout.clone(),
                            keychain: match keychain {
                                KeychainKind::External => Keychain::External,
                                KeychainKind::Internal => Keychain::Internal,
                            },
                            derivation_index,
                        },
                    );
                }
            }
        }
        Ok(Self {
            inputs: Arc::new(inputs),
            outputs: Arc::new(outputs),
            requested: Arc::default(),
        })
    }

    fn missing(&self) -> BTreeSet<OutPoint> {
        self.requested
            .lock()
            .expect("evidence requests are never held across fallible work")
            .clone()
    }
}

fn fetch_due_parents(client: &impl ElectrumApi, due: &[OutPoint]) -> Vec<(OutPoint, Transaction)> {
    let mut parents = Vec::new();
    let Ok(acquisition_deadline) = NativeDeadline::after(Duration::from_secs(6)) else {
        return parents;
    };
    for outpoint in due {
        if acquisition_deadline.remaining().is_err() {
            break;
        }
        match client.transaction_get(&outpoint.txid) {
            Ok(parent) if parent.compute_txid() == outpoint.txid => {
                parents.push((*outpoint, parent));
            }
            // Missing/invalid parent evidence is local to that proposal.
            // The independent tip/observation request below determines
            // backend health; one bogus named input cannot hide the wallet.
            _ => {}
        }
    }
    parents
}

/// Acquired parent bytes become local evidence only after identity/ownership
/// checks and durable persistence. Database errors remain distinct from absence.
fn retain_verified_parent(
    wallet: &BrowserWallet,
    outpoint: &OutPoint,
    parent: Transaction,
) -> Result<Option<ResolvedInput>, BrowserError> {
    if parent.compute_txid() != outpoint.txid {
        return Ok(None);
    }
    let Some(txout) = parent.output.get(outpoint.vout as usize).cloned() else {
        return Ok(None);
    };
    let memory = crate::wallet::electrum_memory::MemoryGuard::new();
    let mut state = wallet.lock()?;
    memory.reserve_candidate(&state.wallet)?;
    let mut candidate = state.mutation_candidate()?;
    let Some((keychain, derivation_index)) =
        candidate.derivation_of_spk(txout.script_pubkey.clone())
    else {
        return Ok(None);
    };
    let mut update = bdk_wallet::Update::default();
    update.tx_update.txs.push(Arc::new(parent));
    candidate
        .apply_update(update)
        .map_err(|_| invalid("verified input evidence could not be applied"))?;
    state.commit_candidate(candidate)?;
    Ok(Some(ResolvedInput {
        outpoint: *outpoint,
        txout,
        derivation_index,
        keychain: match keychain {
            KeychainKind::External => Keychain::External,
            KeychainKind::Internal => Keychain::Internal,
        },
    }))
}

impl WalletView for LocalWalletView {
    fn output_derivation(&self, script: &bitcoin::Script) -> Option<(Keychain, u32)> {
        self.outputs.get(script).copied()
    }
    fn resolve(&self, outpoint: &OutPoint) -> Option<ResolvedInput> {
        if let Some(input) = self.inputs.get(outpoint) {
            return Some(input.clone());
        }
        let mut requested = self
            .requested
            .lock()
            .expect("evidence request lock is local and infallible");
        if requested.len() < 4096 {
            requested.insert(*outpoint);
        }
        None
    }
}

#[derive(Default)]
struct BackendConnection {
    tally_endpoint: Option<(BrowserNetwork, String)>,

    tally_retry_at: Option<Instant>,

    tally_pending: Option<tally_chain::Pending>,
    /// A selected input read or a completed relay read still awaits Member adoption.
    tally_read_owner: std::sync::Weak<()>,
    wallet_watch: Option<wallet_jobs::Watch>,
    evidence_retry: BTreeMap<OutPoint, Instant>,
}

impl BackendConnection {
    fn evidence_due(&mut self, missing: &BTreeSet<OutPoint>) -> Vec<OutPoint> {
        let now = Instant::now();
        self.evidence_retry
            .retain(|input, _| missing.contains(input));
        let due: Vec<_> = missing
            .iter()
            .filter(|input| {
                self.evidence_retry
                    .get(input)
                    .is_none_or(|retry| now >= *retry)
            })
            .take(16)
            .copied()
            .collect();
        for input in &due {
            self.evidence_retry
                .insert(*input, now + Duration::from_secs(10));
        }
        due
    }
}

fn same_inputs(left: &[OutPoint], right: &[OutPoint]) -> bool {
    left.len() == right.len() && left.iter().all(|input| right.contains(input))
}

/// Progress a changing SQL page using actual visited identities; an empty
/// filtered tail must wrap so earlier restored work cannot be stranded.
fn next_attempted_page_cursor(
    current: u64,
    sequences: &[u64],
    more: bool,
    attempted: usize,
) -> u64 {
    if sequences.is_empty() || (attempted >= sequences.len() && !more) {
        return 0;
    }
    attempted
        .checked_sub(1)
        .and_then(|index| sequences.get(index))
        .copied()
        .unwrap_or(current)
}

#[derive(Clone, Default)]
struct ChainFacts {
    values: Arc<Vec<InputChainObservation>>,
    _memory: Option<roundtable_core::transport::memory::MemoryGuard>,
}

#[derive(Clone, Default)]
struct ObservedChain {
    observations: BTreeMap<Txid, (Vec<OutPoint>, ChainSnapshot)>,
    input_facts: BTreeMap<Txid, ChainFacts>,
    actionable: BTreeSet<OutPoint>,
    observed_at: BTreeMap<Txid, NativeObservation>,
    actionable_at: BTreeMap<OutPoint, NativeObservation>,
    /// Separate authority for a completed witness; never usable to sign.
    submittable: BTreeSet<Txid>,
    cursor: usize,
    tip: Option<bdk_wallet::bitcoin::BlockHash>,
}

impl ObservedChain {
    fn acquire_progress(
        reader: &impl ChainReader,
        requests: &[roundtable::table::member::MotionState],
        previous: &Self,
    ) -> (Option<Self>, usize) {
        let mut attempted = 0;
        let result = Self::acquire_counted(reader, requests, previous, &mut attempted);
        (result, attempted)
    }

    /// P7: payments that owe local work are observed first on every pass, then
    /// one history page with whatever budget remains. Only history rows count
    /// as attempted, because only they move the history cursor.
    fn acquire_owed_first(
        reader: &impl ChainReader,
        owed: &[roundtable::table::member::MotionState],
        history: &[roundtable::table::member::MotionState],
        previous: Self,
    ) -> (Option<Self>, usize) {
        let mut previous = previous;
        previous.cursor = 0;
        if owed.is_empty() {
            return Self::acquire_progress(reader, history, &previous);
        }
        let Some(mut first) = Self::acquire_progress(reader, owed, &previous).0 else {
            return (None, 0);
        };
        first.cursor = 0;
        if reader.budget_exhausted() {
            return (Some(first), 0);
        }
        Self::acquire_progress(reader, history, &first)
    }

    fn acquire_counted(
        reader: &impl ChainReader,
        requests: &[roundtable::table::member::MotionState],
        previous: &Self,
        attempted: &mut usize,
    ) -> Option<Self> {
        let started = NativeInstant::now().ok()?;
        let final_tip = reader.reserve_final_tip()?;
        let tip = reader.tip()?;
        let mut result = previous.clone();
        result.tip = Some(tip);
        if result.tip != previous.tip {
            result.observations.clear();
            result.input_facts.clear();
            result.observed_at.clear();
            result.actionable.clear();
            result.actionable_at.clear();
            result.submittable.clear();
        }
        for (offset, request) in requests
            .iter()
            .cycle()
            .skip(previous.cursor.min(requests.len()))
            .take(requests.len().min(32))
            .enumerate()
        {
            if started.elapsed().ok()? > Duration::from_secs(10) || reader.budget_exhausted() {
                break;
            }
            *attempted += 1;
            result.cursor = (previous.cursor + offset + 1) % requests.len().max(1);
            let txid = request.header.txid;
            let inputs = &request.inputs;
            let observed_started = NativeObservation::now().ok()?;
            let all_evidence = inputs.iter().all(|input| reader.has_evidence(input));
            if inputs.is_empty() || inputs.iter().all(|input| !reader.has_evidence(input)) {
                result.observations.remove(&txid);
                result.input_facts.remove(&txid);
                result.observed_at.remove(&txid);
                result.submittable.remove(&txid);
                for input in inputs {
                    result.actionable.remove(input);
                    result.actionable_at.remove(input);
                }
                continue;
            }
            let retained = previous
                .observations
                .get(&txid)
                .filter(|(old_inputs, observation)| {
                    same_inputs(old_inputs, inputs)
                        && observation.confirmations > 0
                        && all_evidence
                        && previous.tip == result.tip
                });
            let observation = match retained {
                Some((_, observation)) => *observation,
                None => reader
                    .observation(&txid, inputs)
                    .unwrap_or_else(stale_chain),
            };
            if all_evidence
                && observation.is_fresh
                && observation.confirmations == 0
                && observation.spender.is_none()
                && reader.actionable(inputs) == Some(true)
            {
                result.actionable.extend(inputs.iter().copied());
                result.actionable_at.extend(
                    inputs
                        .iter()
                        .map(|input| (*input, observed_started.clone())),
                );
            } else {
                for input in inputs {
                    result.actionable.remove(input);
                    result.actionable_at.remove(input);
                }
            }
            result.observed_at.insert(txid, observed_started);
            result.submittable.remove(&txid);
            if all_evidence && observation.permits_signed_submission(&txid) {
                let strict = inputs.iter().all(|input| result.actionable.contains(input));
                if strict || reader.submittable(&txid, inputs) == Some(true) {
                    result.submittable.insert(txid);
                }
            }
            if retained.is_none() {
                result.input_facts.insert(txid, reader.facts(&txid, inputs));
            }
            result
                .observations
                .insert(txid, (inputs.clone(), observation));
        }
        drop(final_tip);
        let after = reader.tip()?;
        if after != tip {
            return None;
        }
        result.bound();
        Some(result)
    }

    fn for_approval(
        reader: &ElectrumChain<'_, impl ElectrumApi>,
        review: &ReviewedPayment,
    ) -> Option<Self> {
        let acquired = reader.acquire_approval_chain(review.txid(), review.inputs())?;
        let observation = acquired.value.observation?;
        let tip = acquired.value.tip.hash;
        let actionable = acquired.value.actionable;
        // The final coherence read carries its original observation age. A
        // reply, worker handoff or later command stage cannot restart it.
        let started = acquired.observed_at;
        let facts = ChainFacts {
            values: Arc::new(acquired.value.facts),
            _memory: Some(acquired.value.memory),
        };
        let mut result = Self {
            observations: [(review.txid(), (review.inputs().to_vec(), observation))].into(),
            input_facts: [(review.txid(), facts)].into(),
            actionable: if actionable {
                review.inputs().iter().copied().collect()
            } else {
                BTreeSet::new()
            },
            observed_at: [(review.txid(), started.clone())].into(),
            actionable_at: review
                .inputs()
                .iter()
                .map(|input| (*input, started.clone()))
                .collect(),
            submittable: BTreeSet::new(),
            cursor: 0,
            tip: Some(tip),
        };
        result.bound();
        Some(result)
    }

    /// Fresh exact-input evidence for submission only. It deliberately carries
    /// no unspent/signing authority, including when the node may accept a
    /// replacement of an unconfirmed competitor.
    fn for_submission(reader: &impl ChainReader, review: &ReviewedPayment) -> Option<Self> {
        let started = NativeObservation::now().ok()?;
        let final_tip = reader.reserve_final_tip()?;
        let tip = reader.tip()?;
        let observation = reader.observation(&review.txid(), review.inputs())?;
        let submittable = reader.submittable(&review.txid(), review.inputs())?;
        let facts = reader.facts(&review.txid(), review.inputs());
        drop(final_tip);
        if tip != reader.tip()? {
            return None;
        }
        let mut result = Self {
            observations: [(review.txid(), (review.inputs().to_vec(), observation))].into(),
            input_facts: [(review.txid(), facts)].into(),
            observed_at: [(review.txid(), started.clone())].into(),
            submittable: if submittable && observation.permits_signed_submission(&review.txid()) {
                [review.txid()].into()
            } else {
                BTreeSet::new()
            },
            tip: Some(tip),
            ..Default::default()
        };
        result.bound();
        Some(result)
    }

    fn merge_display(&mut self, fresh: &Self) {
        if self.tip != fresh.tip {
            self.observations.clear();
            self.input_facts.clear();
            self.observed_at.clear();
            self.actionable.clear();
            self.actionable_at.clear();
            self.submittable.clear();
        }
        self.tip = fresh.tip;
        for (txid, (inputs, observation)) in &fresh.observations {
            self.submittable.remove(txid);
            if fresh.submittable.contains(txid) {
                self.submittable.insert(*txid);
            }
            for input in inputs {
                self.actionable.remove(input);
                self.actionable_at.remove(input);
            }
            self.observations
                .insert(*txid, (inputs.clone(), *observation));
            if let Some(at) = fresh.observed_at.get(txid) {
                self.observed_at.insert(*txid, at.clone());
            }
            if let Some(facts) = fresh.input_facts.get(txid) {
                self.input_facts.insert(*txid, facts.clone());
            }
        }
        self.actionable.extend(fresh.actionable.iter().copied());
        self.actionable_at.extend(
            fresh
                .actionable_at
                .iter()
                .map(|(input, at)| (*input, at.clone())),
        );
        self.bound();
    }

    fn invalidate_inputs(&mut self, inputs: &[OutPoint]) {
        for input in inputs {
            self.actionable.remove(input);
            self.actionable_at.remove(input);
        }
        for (txid, (held, _)) in &self.observations {
            if held.iter().any(|input| inputs.contains(input)) {
                self.observed_at.remove(txid);
                self.submittable.remove(txid);
            }
        }
    }

    fn bound(&mut self) {
        // Compact observations only; durable conflict fences survive eviction.
        // Bound both nested input vectors and independent action evidence.
        while self.observations.len() > 256
            || self
                .observations
                .values()
                .map(|(inputs, _)| inputs.len())
                .sum::<usize>()
                > 4096
        {
            let Some(txid) = self
                .observations
                .keys()
                .min_by_key(|id| self.observed_at.get(*id).map(NativeObservation::started_at))
                .copied()
            else {
                break;
            };
            self.observations.remove(&txid);
            self.input_facts.remove(&txid);
            self.observed_at.remove(&txid);
            self.submittable.remove(&txid);
        }
        while self.actionable.len() > 4096 {
            let Some(input) = self
                .actionable_at
                .iter()
                .min_by_key(|(_, at)| at.started_at())
                .map(|(input, _)| *input)
                .or_else(|| self.actionable.first().copied())
            else {
                break;
            };
            self.actionable.remove(&input);
            self.actionable_at.remove(&input);
        }
    }
    /// Consume each elapsed display timestamp once, including cached proposals
    /// beyond the snapshot's first page. Raw observations and input facts stay
    /// available for acquisition and durable conflict handling; action authority
    /// has already elapsed at the shorter authority boundary.
    fn expire_display(&mut self) -> bool {
        let mut changed = false;
        self.observed_at.retain(|txid, at| {
            let retain = at.elapsed().is_ok_and(|age| age < CHAIN_DISPLAY_MAX_AGE);
            if !retain
                && self
                    .observations
                    .get(txid)
                    .is_some_and(|(_, observation)| observation.is_fresh)
            {
                changed = true;
            }
            retain
        });
        changed
    }
    fn display_observe(&self, txid: &Txid, inputs: &[OutPoint]) -> ChainSnapshot {
        self.observations
            .get(txid)
            .filter(|(held, observation)| {
                same_inputs(held, inputs) && observation.is_fresh && self.display_fresh(txid)
            })
            .map_or_else(stale_chain, |(_, observation)| *observation)
    }
    fn fresh(&self, txid: &Txid) -> bool {
        self.observed_at
            .get(txid)
            .is_some_and(|at| at.elapsed().is_ok_and(|age| age < CHAIN_AUTHORITY_MAX_AGE))
    }
    fn display_fresh(&self, txid: &Txid) -> bool {
        self.observed_at
            .get(txid)
            .is_some_and(|at| at.elapsed().is_ok_and(|age| age < CHAIN_DISPLAY_MAX_AGE))
    }
}

impl ChainView for ObservedChain {
    fn observe(&self, txid: &Txid) -> ChainSnapshot {
        let mut observation = self
            .observations
            .get(txid)
            .map_or_else(stale_chain, |(_, value)| *value);
        observation.is_fresh &= self.fresh(txid);
        observation
    }
    fn observe_inputs(&self, txid: &Txid, inputs: &[OutPoint]) -> ChainSnapshot {
        if self
            .observations
            .get(txid)
            .is_some_and(|(held, _)| same_inputs(held, inputs))
        {
            self.observe(txid)
        } else {
            stale_chain()
        }
    }
    fn inputs_actionable(&self, inputs: &[OutPoint]) -> bool {
        !inputs.is_empty()
            && inputs.iter().all(|input| {
                self.actionable.contains(input)
                    && self.actionable_at.get(input).is_some_and(|at| {
                        at.elapsed().is_ok_and(|age| age < CHAIN_AUTHORITY_MAX_AGE)
                    })
            })
    }
    fn inputs_submittable(&self, txid: &Txid, inputs: &[OutPoint]) -> bool {
        self.submittable.contains(txid)
            && self
                .observe_inputs(txid, inputs)
                .permits_signed_submission(txid)
    }
    fn input_observations(&self, txid: &Txid, inputs: &[OutPoint]) -> Vec<InputChainObservation> {
        if self.observe_inputs(txid, inputs).is_fresh {
            self.input_facts
                .get(txid)
                .map(|facts| (*facts.values).clone())
                .unwrap_or_default()
        } else {
            Vec::new()
        }
    }
    fn broadcast(&self, _transaction: &Transaction) -> BroadcastOutcome {
        BroadcastOutcome::Unknown
    }
}

/// Immutable-fact acquisition boundary; scripted implementations test history
/// cost, reorg invalidation, and freshness without a backend or wallet database.
trait ChainReader {
    fn reserve_final_tip(&self) -> Option<payment_chain::FinalTipBudget<'_>> {
        Some(payment_chain::FinalTipBudget::scripted())
    }
    fn budget_exhausted(&self) -> bool {
        false
    }
    fn tip(&self) -> Option<bdk_wallet::bitcoin::BlockHash>;
    fn has_evidence(&self, input: &OutPoint) -> bool;
    fn observation(&self, txid: &Txid, inputs: &[OutPoint]) -> Option<ChainSnapshot>;
    fn actionable(&self, inputs: &[OutPoint]) -> Option<bool>;
    fn submittable(&self, _txid: &Txid, inputs: &[OutPoint]) -> Option<bool> {
        self.actionable(inputs)
    }
    fn facts(&self, txid: &Txid, inputs: &[OutPoint]) -> ChainFacts {
        ChainFacts {
            values: Arc::new(self.input_observations(txid, inputs)),
            _memory: None,
        }
    }
    fn input_observations(&self, _txid: &Txid, _inputs: &[OutPoint]) -> Vec<InputChainObservation> {
        Vec::new()
    }
}

impl<C: ElectrumApi> ChainReader for ElectrumChain<'_, C> {
    fn reserve_final_tip(&self) -> Option<payment_chain::FinalTipBudget<'_>> {
        payment_chain::FinalTipBudget::reserve(&self.remaining_requests)
    }
    fn budget_exhausted(&self) -> bool {
        // Any further page needs both its initial and final tip reads.
        self.deadline.remaining().is_err() || self.remaining_requests.get() < 2
    }
    fn tip(&self) -> Option<bdk_wallet::bitcoin::BlockHash> {
        self.take_request()?;
        self.rpc("blockchain.headers.subscribe", || {
            self.client.block_headers_subscribe()
        })
        .map(|tip| tip.header.block_hash())
    }
    fn has_evidence(&self, input: &OutPoint) -> bool {
        self.wallet.resolve(input).is_some()
    }
    fn observation(&self, txid: &Txid, inputs: &[OutPoint]) -> Option<ChainSnapshot> {
        ElectrumChain::observation(self, txid, inputs)
    }
    fn actionable(&self, inputs: &[OutPoint]) -> Option<bool> {
        ElectrumChain::actionable(self, inputs)
    }
    fn submittable(&self, txid: &Txid, inputs: &[OutPoint]) -> Option<bool> {
        ElectrumChain::submittable(self, txid, inputs)
    }
    fn facts(&self, txid: &Txid, _inputs: &[OutPoint]) -> ChainFacts {
        self.input_facts
            .borrow()
            .get(txid)
            .cloned()
            .unwrap_or_default()
    }
    fn input_observations(&self, txid: &Txid, _inputs: &[OutPoint]) -> Vec<InputChainObservation> {
        self.input_facts
            .borrow()
            .get(txid)
            .map(|facts| (*facts.values).clone())
            .unwrap_or_default()
    }
}

struct ElectrumChain<'a, C: ElectrumApi = crate::wallet::electrum_transport::ElectrumLease> {
    developer_log: developer_log::DeveloperLogContext,
    client: &'a C,
    wallet: LocalWalletView,
    deadline: NativeDeadline,
    remaining_requests: Cell<usize>,
    input_facts: std::cell::RefCell<BTreeMap<Txid, ChainFacts>>,
}

impl<C: ElectrumApi> ElectrumChain<'_, C> {
    // Failed evidence requests keep their typed backend reason instead of losing
    // it when the authority path deliberately returns unknown/stale evidence.
    fn rpc<T>(
        &self,
        method: &'static str,
        request: impl FnOnce() -> Result<T, electrum_client::Error>,
    ) -> Option<T> {
        let started = Instant::now();
        match request() {
            Ok(value) => Some(value),
            Err(error) => {
                bitcoin_event(
                    &self.developer_log,
                    "backend.request",
                    "failed",
                    None,
                    "Bitcoin backend evidence request failed",
                    || {
                        let mut fields = serde_json::to_value(
                            crate::wallet::electrum_diagnostics::ElectrumFailure::capture(&error),
                        )
                        .unwrap_or_default();
                        fields["rpc_method"] = serde_json::json!(method);
                        fields["elapsed_ms"] = serde_json::json!(elapsed_millis(started));
                        fields
                    },
                );
                None
            }
        }
    }
    fn take_request(&self) -> Option<()> {
        if self.deadline.remaining().is_err() || self.remaining_requests.get() == 0 {
            return None;
        }
        self.remaining_requests
            .set(self.remaining_requests.get() - 1);
        Some(())
    }
    fn observation(&self, txid: &Txid, inputs: &[OutPoint]) -> Option<ChainSnapshot> {
        let output = self
            .acquire_payment_chain(
                roundtable::runtime::payment_chain::Purpose::Observe,
                *txid,
                inputs,
            )?
            .value;
        self.input_facts.borrow_mut().insert(
            *txid,
            ChainFacts {
                values: Arc::new(output.facts),
                _memory: Some(output.memory),
            },
        );
        output.observation
    }
    fn actionable(&self, inputs: &[OutPoint]) -> Option<bool> {
        self.acquire_payment_chain(
            roundtable::runtime::payment_chain::Purpose::Actionable,
            Txid::all_zeros(),
            inputs,
        )
        .map(|output| output.value.actionable)
    }
    fn submittable(&self, txid: &Txid, inputs: &[OutPoint]) -> Option<bool> {
        let facts = self
            .input_facts
            .borrow()
            .get(txid)
            .map(|facts| (*facts.values).clone())
            .unwrap_or_default();
        if !roundtable::table::seams::input_facts_allow_signed_submission(txid, inputs, &facts) {
            return Some(false);
        }
        self.acquire_payment_chain(
            roundtable::runtime::payment_chain::Purpose::Submission(facts),
            *txid,
            inputs,
        )
        .map(|output| output.value.submittable)
    }
}

impl<C: ElectrumApi> ChainView for ElectrumChain<'_, C> {
    fn observe(&self, txid: &Txid) -> ChainSnapshot {
        let outpoints = self
            .rpc("blockchain.transaction.get", || {
                self.client.transaction_get(txid)
            })
            .filter(|transaction| transaction.compute_txid() == *txid)
            .map(|transaction| {
                transaction
                    .input
                    .iter()
                    .map(|input| input.previous_output)
                    .collect::<Vec<_>>()
            });
        outpoints
            .and_then(|outpoints| self.observation(txid, &outpoints))
            .unwrap_or_else(stale_chain)
    }
    fn observe_inputs(&self, txid: &Txid, outpoints: &[OutPoint]) -> ChainSnapshot {
        self.observation(txid, outpoints)
            .unwrap_or_else(stale_chain)
    }
    fn inputs_actionable(&self, outpoints: &[OutPoint]) -> bool {
        self.actionable(outpoints) == Some(true)
    }
    fn inputs_submittable(&self, txid: &Txid, outpoints: &[OutPoint]) -> bool {
        self.submittable(txid, outpoints) == Some(true)
    }
    fn input_observations(
        &self,
        txid: &Txid,
        _outpoints: &[OutPoint],
    ) -> Vec<InputChainObservation> {
        self.input_facts
            .borrow()
            .get(txid)
            .map(|facts| (*facts.values).clone())
            .unwrap_or_default()
    }
    fn broadcast(&self, transaction: &Transaction) -> BroadcastOutcome {
        let started = Instant::now();
        let log = self.developer_log.operation("transaction.broadcast");
        let expected = transaction.compute_txid();
        let correlation = expected.to_string();
        bitcoin_event(
            &log,
            "transaction.broadcast",
            "started",
            Some(&correlation),
            "Submitting transaction to the Bitcoin backend",
            || serde_json::json!({}),
        );
        let (outcome, status, mut fields) = match self.client.transaction_broadcast(transaction) {
            Ok(txid) if txid == expected => (
                BroadcastOutcome::Accepted,
                "completed",
                serde_json::json!({"reason": "accepted"}),
            ),
            Ok(returned) => (
                BroadcastOutcome::Unknown,
                "unknown",
                serde_json::json!({
                    "reason": "transaction_id_mismatch", "expected_txid": expected.to_string(), "returned_txid": returned.to_string(),
                }),
            ),
            Err(error) => {
                let outcome = crate::wallet::electrum_diagnostics::classify_broadcast_error(&error);
                let status = match outcome {
                    BroadcastOutcome::Accepted => "completed",
                    BroadcastOutcome::Rejected(_) => "rejected",
                    BroadcastOutcome::Unknown => "unknown",
                };
                (
                    outcome,
                    status,
                    serde_json::to_value(
                        crate::wallet::electrum_diagnostics::ElectrumFailure::capture(&error),
                    )
                    .unwrap_or_default(),
                )
            }
        };
        fields["elapsed_ms"] = serde_json::json!(elapsed_millis(started));
        let message = match outcome {
            BroadcastOutcome::Accepted => "Bitcoin backend accepted the transaction",
            BroadcastOutcome::Rejected(_) => "Bitcoin backend refused this attempt",
            BroadcastOutcome::Unknown => "Transaction submission outcome is unknown",
        };
        bitcoin_event(
            &log,
            "transaction.broadcast",
            status,
            Some(&correlation),
            message,
            || fields,
        );
        outcome
    }
}

fn logged_wallet_action(
    parent: &developer_log::DeveloperLogContext,
    operation: &str,
    action: impl FnOnce(
        &developer_log::DeveloperLogContext,
    ) -> Result<BrowserTableSnapshot, BrowserError>,
) -> Result<BrowserTableSnapshot, BrowserError> {
    let log = parent.operation(operation);
    let started = Instant::now();
    bitcoin_event(
        &log,
        operation,
        "started",
        None,
        "Refreshing wallet state",
        || serde_json::json!({}),
    );
    let result = action(&log);
    match &result {
        Ok(snapshot) => {
            log.observe_state(snapshot);
            bitcoin_event(
                &log,
                operation,
                "completed",
                None,
                "Wallet refresh operation completed",
                || {
                    serde_json::json!({
                        "elapsed_ms": elapsed_millis(started), "revision": snapshot.revision,
                    })
                },
            );
        }
        Err(error) => record_bitcoin_failure(&log, operation, None, started, error),
    }
    result
}

fn logged_formation_action(
    session: &BrowserTableSession,
    operation: &str,
    action: impl FnOnce() -> Result<BrowserTableSnapshot, BrowserError>,
) -> Result<BrowserTableSnapshot, BrowserError> {
    logged_formation_action_with_log(&session.developer_log(), operation, action)
}

fn logged_formation_action_with_log(
    parent: &developer_log::DeveloperLogContext,
    operation: &str,
    action: impl FnOnce() -> Result<BrowserTableSnapshot, BrowserError>,
) -> Result<BrowserTableSnapshot, BrowserError> {
    let log = parent.operation(operation);
    let started = Instant::now();
    bitcoin_event(
        &log,
        operation,
        "started",
        None,
        "Processing a table formation action",
        || serde_json::json!({}),
    );
    let result = action();
    match &result {
        Ok(snapshot) => {
            log.observe_state(snapshot);
            bitcoin_event(
                &log,
                operation,
                "completed",
                None,
                "Table formation action saved",
                || {
                    serde_json::json!({
                        "elapsed_ms": elapsed_millis(started), "formation_candidate_id": snapshot.formation.candidate_id,
                        "revision": snapshot.revision,
                    })
                },
            );
        }
        Err(error) => record_bitcoin_failure(&log, operation, None, started, error),
    }
    result
}

fn bitcoin_event(
    log: &developer_log::DeveloperLogContext,
    operation: &str,
    status: &str,
    correlation: Option<&str>,
    summary: &str,
    fields: impl FnOnce() -> serde_json::Value,
) {
    if log.bitcoin_enabled(operation, status) {
        log.bitcoin(operation, status, correlation, summary, fields());
    }
}

fn elapsed_millis(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn bitcoin_error_category(error: &BrowserError) -> &'static str {
    match error {
        BrowserError::InvalidInput { .. }
        | BrowserError::RecoveryCustodyMismatch { .. }
        | BrowserError::WrongRoundtableFile { .. } => "invalid_input",
        BrowserError::Database { .. } => "database",
        BrowserError::Protocol { .. } => "protocol",
        BrowserError::UnsupportedProfile { .. } => "unsupported_profile",
        BrowserError::Signing { .. } => "signing",
        BrowserError::Electrum { .. } => "electrum",
        BrowserError::Execution { .. } => "execution",
        BrowserError::Internal { .. } => "internal",
    }
}

fn sync_measurements(result: &crate::wallet::BrowserSyncResult) -> serde_json::Value {
    serde_json::json!({
        "measurement_scope": "last_persisted_backend_update",
        "tip_height": result.tip.height, "tip_hash": result.tip.block_hash,
        "database_changed": result.database_changed, "chain_update_received": result.chain_update_received,
        "received_transactions": result.received_transactions, "received_txouts": result.received_txouts,
        "received_anchors": result.received_anchors, "received_mempool_entries": result.received_mempool_entries,
        "received_evictions": result.received_evictions, "wallet_transactions": result.wallet_transactions,
        "wallet_unspent_outputs": result.wallet_unspent_outputs,
        "last_active_external_index": result.last_active_external_index,
        "last_active_internal_index": result.last_active_internal_index,
    })
}

fn bitcoin_failure_fields(error: &BrowserError) -> serde_json::Value {
    let mut fields = serde_json::json!({"error_category": bitcoin_error_category(error)});
    if let BrowserError::Execution { status, details } = error {
        fields["execution_status"] = serde_json::json!(format!("{status:?}"));
        // Closed labels only. Error prose can contain endpoints or wallet data;
        // unknown details must never become diagnostic payloads.
        if *status == crate::wallet::BrowserExecutionStatus::Deferred {
            let boundary = match details.as_str() {
                "storage completion owner is busy" => "storage_completion_owner",
                "delivery owner is busy" => "delivery_owner",
                "chain delivery owner is busy" => "chain_delivery_owner",
                "signing completion owner is busy" => "signing_completion_owner",
                "current wallet scan owns the acquisition turn" => "wallet_scan_acquisition",
                "broadcast state is busy; fresh preflight must be reacquired" => {
                    "broadcast_preflight_owner"
                }
                "relay snapshot is busy" => "relay_snapshot",
                "protocol storage completion is pending" => "protocol_storage_pending",
                "command outcome storage is opening" => "command_store_opening",
                "command outcome storage is in use" => "command_store_busy",
                "the original preparation completion is pending" => {
                    "preparation_completion_pending"
                }
                "wallet changed after the completed scan observation" => "scan_observation_changed",
                "wallet changed while capturing scan projection" => "scan_projection_changed",
                "wallet operation was superseded before scope capture" => "scan_scope_superseded",
                "wallet scan was superseded before projection adoption" => {
                    "scan_projection_superseded"
                }
                "wallet changed after scan projection capture" => "scan_capture_changed",
                "wallet scan result was superseded before delivery" => "scan_delivery_superseded",
                "wallet scan was superseded before owner capture" => "scan_owner_superseded",
                _ => "unclassified",
            };
            fields["execution_boundary"] = serde_json::json!(boundary);
        }
    }
    let details = match error {
        BrowserError::InvalidInput { details }
        | BrowserError::Database { details }
        | BrowserError::Protocol { details }
        | BrowserError::Signing { details }
        | BrowserError::Electrum { details }
        | BrowserError::Internal { details }
        | BrowserError::Execution { details, .. }
        | BrowserError::RecoveryCustodyMismatch { details } => details,
        BrowserError::WrongRoundtableFile { .. } => "invalid_input",
        BrowserError::UnsupportedProfile { profile, .. } => profile,
    };
    if matches!(error, BrowserError::Electrum { .. }) {
        if let Some(failure) = crate::wallet::electrum_diagnostics::ElectrumFailure::decode(details)
        {
            let value = serde_json::to_value(failure).unwrap_or_default();
            if let Some(values) = value.as_object() {
                fields.as_object_mut().unwrap().extend(values.clone());
            }
            return fields;
        }
    }
    if let BrowserError::Protocol { details } = error {
        let reason = details
            .strip_prefix("member.")
            .or_else(|| (details == "RoundTable member refused the operation").then_some("other"));
        if let Some(reason) =
            reason.filter(|reason| roundtable::app::diagnostic::privacy::known_reason(reason))
        {
            fields["stage"] = serde_json::json!("member");
            fields["reason"] = serde_json::json!(reason);
            return fields;
        }
    }
    let parts = details.split('.').collect::<Vec<_>>();
    let candidate = match parts.as_slice() {
        ["prepare", stage, reason]
            if matches!(
                *stage,
                "sync_wallet"
                    | "wallet_open"
                    | "reserved_inputs"
                    | "build_candidate"
                    | "commit_candidate"
                    | "review_payment"
                    | "payment_projection"
                    | "project_motions"
            ) =>
        {
            Some((*stage, *reason))
        }
        [stage @ ("review" | "approve" | "musig2" | "frost"), reason] => Some((*stage, *reason)),
        _ => None,
    };
    if let Some((stage, reason)) = candidate.filter(|(_, reason)| {
        matches!(
            *reason,
            "invalid_input"
                | "database"
                | "protocol"
                | "unsupported_profile"
                | "signing"
                | "electrum"
                | "internal"
                | "wallet_revision_changed"
                | "not_formed"
                | "no_such_motion"
                | "unknown_input"
                | "invalid_payment"
                | "recipient_encoding"
                | "recipient_network"
                | "signet_recipient_network"
                | "recipient_type"
                | "payment_amount"
                | "dust_amount"
                | "fee_rate"
                | "review_changed"
                | "stale_chain"
                | "inputs_unavailable"
                | "replacement_unsupported"
                | "too_large"
                | "musig2_restart_required"
                | "musig2_replacement_required"
                | "musig2_conflict"
                | "external_signer_required"
                | "signing_unnecessary"
                | "signing_route_blocked"
                | "signing_data_changed"
                | "signing_data_checking"
                | "signing_data_insufficient"
                | "signing_data_evidence_unavailable"
                | "signing_data_chain_unavailable"
                | "signing_data_storage_unavailable"
                | "signing_data_capacity_unavailable"
                | "signing_data_recovery_required"
                | "signing_data_policy_changing"
                | "proposal_limit"
                | "store_no_such_motion"
                | "store_undurable"
                | "store_latch_refused"
                | "store_context_mismatch"
                | "store_capacity"
                | "store_reopen_required"
                | "store_log"
                | "store_io"
                | "proposal_changed"
                | "proposal_closed"
                | "proposal_ineligible"
                | "descriptor"
                | "policy"
                | "spending_policy_required"
                | "version_zero"
                | "version_one_csv"
                | "lock_time"
                | "rbf_sequence_csv"
                | "fee_too_low"
                | "fee_rate_too_low"
                | "no_utxos_selected"
                | "output_below_dust_limit"
                | "coin_selection"
                | "no_recipients"
                | "psbt"
                | "missing_key_origin"
                | "unknown_utxo"
                | "missing_non_witness_utxo"
                | "miniscript_psbt"
        )
    }) {
        fields["stage"] = serde_json::json!(stage);
        fields["reason"] = serde_json::json!(reason);
    }
    fields
}

fn record_bitcoin_failure(
    log: &developer_log::DeveloperLogContext,
    operation: &str,
    correlation: Option<&str>,
    started: Instant,
    error: &BrowserError,
) {
    record_bitcoin_failure_fields(
        log,
        operation,
        correlation,
        started,
        bitcoin_failure_fields(error),
    );
}

fn record_bitcoin_failure_fields(
    log: &developer_log::DeveloperLogContext,
    operation: &str,
    correlation: Option<&str>,
    started: Instant,
    mut fields: serde_json::Value,
) {
    fields["elapsed_ms"] = serde_json::json!(elapsed_millis(started));
    let (status, summary) = developer_log::unfinished(operation, &fields);
    bitcoin_event(&log, operation, status, correlation, summary, || fields);
}

fn stale_chain() -> ChainSnapshot {
    ChainSnapshot {
        tip_height: 0,
        confirmations: 0,
        spender: None,
        spender_confirmations: None,
        is_fresh: false,
    }
}

struct ColdChain;
impl ChainView for ColdChain {
    fn observe(&self, _txid: &Txid) -> ChainSnapshot {
        stale_chain()
    }
    fn broadcast(&self, _transaction: &Transaction) -> BroadcastOutcome {
        BroadcastOutcome::Unknown
    }
}

/// Which owned output a self-send lands on.
///
/// Every output belongs to this descriptor, so no output is a payment out and
/// the choice is presentational only: the amount leaving the table is zero
/// either way. The one branch fact a PSBT proves is the keychain, and BDK draws
/// change from the internal branch, so a single external-branch output is the
/// destination the proposer paid. When the branches cannot separate one — a
/// drain onto several external addresses, or a rotation onto a change address —
/// the largest owned output is reported, lowest index breaking a tie.
fn self_send_destination(
    review: &PaymentReview,
) -> Result<(&bdk_wallet::bitcoin::TxOut, Option<u64>), BrowserError> {
    let mut external = review.outputs().iter().filter(|output| {
        matches!(
            output.ownership(),
            roundtable_core::spend_verification::script::OutputOwnership::Owned {
                keychain: Keychain::External,
                ..
            }
        )
    });
    if let (Some(only), None) = (external.next(), external.next()) {
        return Ok((only.txout(), Some(only.txout().value.to_sat())));
    }
    if let [only] = review.outputs() {
        return Ok((only.txout(), Some(only.txout().value.to_sat())));
    }
    review
        .outputs()
        .iter()
        .max_by_key(|output| {
            (
                output.txout().value,
                std::cmp::Reverse(output.output_index()),
            )
        })
        .map(|output| (output.txout(), None))
        .ok_or_else(|| invalid("reference payment has no outputs"))
}

fn payment_projection(
    txid: Txid,
    review: &PaymentReview,
    network: bdk_wallet::bitcoin::Network,
) -> Result<BrowserTablePayment, BrowserError> {
    let foreign = review
        .outputs()
        .iter()
        .filter(|output| !output.ownership().is_owned())
        .collect::<Vec<_>>();
    if foreign.len() > 1
        || review
            .outputs()
            .iter()
            .any(|output| output.ownership().is_suspicious())
    {
        return Err(invalid(
            "reference payment requires one recipient and verified change",
        ));
    }
    // Zero foreign outputs is a self-send: consolidation or address rotation,
    // a valid BDK spend that pays only scripts this descriptor owns. Nothing
    // leaves the table, so the amount leaving is exactly zero and every output
    // counts as change; the fee is the whole cost. `destination` is still
    // reported so a co-signer can see where the coins land.
    let (recipient, amount_sat, self_transfer_sat) = match foreign.first() {
        Some(paid) => (paid.txout(), paid.txout().value.to_sat(), None),
        None => {
            let (destination, amount) = self_send_destination(review)?;
            (destination, 0, amount)
        }
    };
    let change_sat = review
        .outputs()
        .iter()
        .filter(|output| output.ownership().is_owned())
        .map(|output| output.txout().value.to_sat())
        .sum();
    let total_output: u64 = review
        .outputs()
        .iter()
        .map(|output| output.txout().value.to_sat())
        .sum();
    Ok(BrowserTablePayment {
        txid: txid.to_string(),
        recipient: Address::from_script(&recipient.script_pubkey, network)
            .map_err(|_| invalid("recipient is not an address"))?
            .to_string(),
        amount_sat,
        self_transfer_sat,
        fee_sat: review.fee_sat(),
        total_input_sat: total_output
            .checked_add(review.fee_sat())
            .ok_or_else(|| invalid("payment value overflow"))?,
        change_sat,
        maximum_finalized_vbytes: review.maximum_finalized_vbytes(),
        maximum_fee_rate_sat_per_kwu: review.maximum_fee_rate_sat_per_kwu(),
        explicitly_rbf: review.explicitly_rbf(),
        absolute_lock_time: review.absolute_lock_time(),
    })
}

impl BrowserTableSession {}
