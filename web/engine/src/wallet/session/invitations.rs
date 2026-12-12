//! Explicit invitation consent and memberless cancellation delivery.

use super::decision_store::DecisionStore;
use super::developer_log::{BrowserTableDeveloperLog, DeveloperLogContext};
use roundtable::table::negotiation::{InvitationObserver, RefusalEvidence};
#[path = "invitation_check.rs"]
mod check;
#[path = "negotiated_invitations.rs"]
mod negotiated;
#[path = "invitation_observation.rs"]
mod observation;
#[path = "invitation_review_jobs.rs"]
mod review_jobs;
use super::*;
pub use check::{BrowserTableInvitationCheckMetadata, BrowserTableInvitationCheckReason};
use observation::{AcceptanceProbe, AcceptedObservation};
pub use review_jobs::BrowserTableInvitationObservationJob;
use roundtable::table::invitation::Context;

const MAX_DECISIONS: usize = 64;
const MAX_OBSERVATIONS: usize = 64;
const MAX_OWNERS: usize = 128;
const MAX_ACTIVE: usize = 8;
#[path = "invitation_decision_opening.rs"]
mod opening;
pub use opening::BrowserTableInvitationDecisionsOpenJob;
#[path = "invitation_decision_jobs.rs"]
mod jobs;
pub use jobs::BrowserTableInvitationDecisionJob;
#[path = "invitation_notification_jobs.rs"]
mod notification_jobs;
pub use notification_jobs::BrowserTableInvitationNotificationsJob;
#[path = "invitation_installation_jobs.rs"]
mod installation_jobs;
pub use installation_jobs::{
    BrowserTableInvitationInstallationJob, BrowserTableInvitationInstallationResult,
    BrowserTablePendingAcceptanceDetails,
};
#[path = "invitation_relay_jobs.rs"]
mod relay_jobs;
pub use relay_jobs::BrowserTableInvitationRelayJob;
#[path = "invitation_ownership_jobs.rs"]
mod ownership_jobs;
pub use ownership_jobs::BrowserTableInvitationOwnershipJob;

#[path = "invitation_values.rs"]
mod values;

pub use roundtable::app::invitation::InvitationDecision as BrowserTableInvitationDecision;

pub use roundtable::app::invitation::InvitationStatus as BrowserTableInvitationStatus;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BrowserTableInvitationSnapshot {
    pub review_id: String,
    pub attachment_digest: String,
    pub table_fingerprint: String,
    pub table_name: String,
    pub founder_name: Option<String>,
    pub initial_member_name: Option<String>,
    pub network: BrowserNetwork,
    pub seat_number: u32,
    pub threshold: u32,
    pub participant_count: u32,
    pub wallet_kind: BrowserTableWalletKind,
    pub formation_relay_urls: Vec<String>,
    pub wallet_relay_urls: Vec<String>,
    pub founder_public: String,
    pub local_decision: BrowserTableInvitationDecision,
    pub status: BrowserTableInvitationStatus,
    pub check: BrowserTableInvitationCheckMetadata,
    pub canceled_seat: Option<u32>,
    pub cancellation_id: Option<String>,
    pub durable: bool,
    pub delivery: Option<BrowserTableDeliveryProgress>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BrowserTablePendingAcceptance {
    pub decision_id: String,
    pub table_fingerprint: String,
    pub network: BrowserNetwork,
    pub seat_number: u32,
    pub table_name: String,
    pub threshold: u32,
    pub participant_count: u32,
    pub initial_member_name: Option<String>,
    pub wallet_kind: BrowserTableWalletKind,
}

pub use roundtable::app::invitation::RetirementReceipt as BrowserTableRetirementReceipt;

pub use roundtable::app::invitation::InvitationDiagnostics as BrowserTableInvitationDiagnostics;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BrowserTableNotificationRecord {
    pub decision_id: String,
    pub table_fingerprint: String,
    pub table_name: String,
    pub threshold: u32,
    pub participant_count: u32,
    pub initial_member_name: Option<String>,
    pub network: BrowserNetwork,
    pub local_decision: BrowserTableInvitationDecision,
    pub cancellation_id: String,
    pub canceled_seat: u32,
    pub relay_count: u32,
    pub acknowledged_mask: u8,
    pub acknowledged_relay_count: u32,
    pub pending: bool,
    pub runnable: bool,
    pub retry_at: Option<u64>,
    pub generation: u64,
    pub event_id: Option<String>,
    pub delivery: Option<BrowserTableDeliveryProgress>,
    pub service_eligible: bool,
    pub service_deadline_unix: Option<u64>,
    pub relay_active: bool,
    pub next_wake_unix: Option<u64>,
    pub retry_available: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BrowserTableNotificationSnapshot {
    pub pending_count: u32,
    pub runnable: bool,
    pub retry_at: Option<u64>,
    pub records: Vec<BrowserTableNotificationRecord>,
    /// Bounded public recovery delivery after a conflicted formation retires.
    /// This work has no refusal proof and does not represent cancellation.
    pub retained_recovery_execution: Option<BrowserTableExecution>,
}

struct ReviewState {
    check: Arc<Mutex<check::CheckEpisode>>,
    clock: Arc<dyn check::CheckClock>,
    paused: Arc<std::sync::atomic::AtomicBool>,
    negotiated_observer: Option<InvitationObserver>,
    negotiated_refusal: Option<RefusalEvidence>,
    bytes: Option<Zeroizing<Vec<u8>>>,
    invitation: Option<Invitation>,
    snapshot: BrowserTableInvitationSnapshot,
    observing: bool,
    observer_generation: u64,
}

pub struct BrowserTableInvitationReview {
    inner: Mutex<ReviewState>,
    check: Arc<Mutex<check::CheckEpisode>>,
    clock: Arc<dyn check::CheckClock>,
    paused: Arc<std::sync::atomic::AtomicBool>,
    closed: std::sync::atomic::AtomicBool,
    execution: crate::wallet::network_runtime::ExecutionBinding,
    relay_execution: super::relay_execution::RelayExecution,
    developer_log: Mutex<DeveloperLogContext>,
}

impl BrowserTableInvitationReview {
    /// Adopt this invitation owner independently from wallet/session work.
    pub fn set_execution(
        &self,
        execution: Arc<crate::wallet::BrowserExecutionHandle>,
    ) -> Result<(), BrowserError> {
        self.execution.adopt(execution.token())
    }
    /// Revoke before draining workers; this does not acquire the review/store lock.
    pub fn revoke_execution(&self) {
        self.execution.revoke();
        self.paused
            .store(true, std::sync::atomic::Ordering::Release);
    }

    /// Authenticate and retain exact private attachment bytes without custody or I/O effects.

    pub fn from_file_descriptor(
        invitation_fd: i32,
        network: BrowserNetwork,
    ) -> Result<Arc<Self>, BrowserError> {
        Self::from_bytes(read_attachment(invitation_fd)?, network)
    }

    pub fn snapshot(&self) -> Result<BrowserTableInvitationSnapshot, BrowserError> {
        match self.inner.try_lock() {
            Ok(state) => state.project(),
            Err(std::sync::TryLockError::WouldBlock) => Err(BrowserError::Execution {
                status: crate::wallet::BrowserExecutionStatus::Deferred,
                details: "invitation review projection is busy".into(),
            }),
            Err(std::sync::TryLockError::Poisoned(_)) => {
                Err(invalid("invitation review requires reopening"))
            }
        }
    }

    /// Local intent only. Host time is translated to a remaining duration before admission.
    pub fn start_check(
        &self,
        episode_id: u64,
        requested_at_seconds: u64,
        remaining_millis: u64,
    ) -> Result<BrowserTableInvitationSnapshot, BrowserError> {
        if self.closed.load(std::sync::atomic::Ordering::Acquire) {
            return Err(invalid("invitation review is closed"));
        }
        {
            let mut check = self
                .check
                .lock()
                .map_err(|_| invalid("invitation check requires reopening"))?;
            if self.paused.load(std::sync::atomic::Ordering::Acquire) {
                check.pause();
            }
            if check.start(
                episode_id,
                requested_at_seconds,
                remaining_millis,
                self.clock.now(),
            )? {
                self.paused
                    .store(false, std::sync::atomic::Ordering::Release);
            }
        }
        // A busy projection does not roll back or renew the already recorded episode.
        self.snapshot()
    }

    /// Attach the app's optional developer journal without changing invitation state.
    pub fn set_developer_log(&self, log: Arc<BrowserTableDeveloperLog>) {
        let table = self.inner.lock().ok().and_then(|state| {
            state
                .invitation
                .as_ref()
                .map(|invitation| hex(&invitation.context().wallet_id))
        });
        if let Ok(mut context) = self.developer_log.lock() {
            *context = log.context(table);
        }
    }

    /// One bounded read turn. A verified proof stays in memory until persisted by Decisions.
    pub fn observe(&self, now: u64) -> Result<BrowserTableInvitationSnapshot, BrowserError> {
        let token = self.execution.capture().map_err(|error| {
            if matches!(
                &error,
                BrowserError::Execution {
                    status: crate::wallet::BrowserExecutionStatus::Canceled
                        | crate::wallet::BrowserExecutionStatus::Deadline,
                    ..
                }
            ) {
                self.paused
                    .store(true, std::sync::atomic::Ordering::Release);
            }
            error
        })?;
        let authority = self.relay_execution.capture(&token)?;
        self.observe_captured(now, &token, authority, self.check_target()?)
    }

    pub fn close_review(&self) -> Result<(), BrowserError> {
        self.closed
            .store(true, std::sync::atomic::Ordering::Release);
        self.revoke_execution();
        let mut state = self.lock()?;
        state.negotiated_observer = None;
        state.observing = false;
        state.observer_generation = state.observer_generation.saturating_add(1);
        state.invitation = None;
        state.bytes = None;
        state.snapshot.status = BrowserTableInvitationStatus::Closed;
        Ok(())
    }

    /// Release sockets on background without discarding the undecided review.
    pub fn pause_observation(&self) -> Result<(), BrowserError> {
        self.revoke_execution();
        let mut state = self.lock()?;
        state.require_open()?;
        state.negotiated_observer = None;
        state.observing = false;
        state.observer_generation = state.observer_generation.saturating_add(1);
        Ok(())
    }

    pub fn diagnostics(&self) -> Result<BrowserTableInvitationDiagnostics, BrowserError> {
        let state = self.lock()?;
        Ok(BrowserTableInvitationDiagnostics {
            context_fingerprint: state.snapshot.table_fingerprint.clone(),
            table_name: state.snapshot.table_name.clone(),
            threshold: state.snapshot.threshold,
            participant_count: state.snapshot.participant_count,
            initial_member_name: state.snapshot.initial_member_name.clone(),
            local_decision: state.snapshot.local_decision,
            canceled: state.negotiated_refusal.is_some(),
            rejecting_seat: state.snapshot.canceled_seat,
            cancellation_id: state.snapshot.cancellation_id.clone(),
            certified: false,
            member_present: false,
            relay_count: count_u32(state.snapshot.formation_relay_urls.len()),
            acknowledged_relay_count: 0,
            notification_pending: state.snapshot.local_decision
                == BrowserTableInvitationDecision::Rejected,
            retry_at: None,
            delivery: state.snapshot.delivery.clone(),
            service_eligible: false,
            service_deadline_unix: None,
            relay_active: state.negotiated_observer.is_some(),
            next_wake_unix: None,
            retry_available: false,
        })
    }
}

impl BrowserTableInvitationReview {
    // Captured once by the dormant job. Neither worker dispatch nor a later
    // foreground adoption may replace this owner or check episode.
    fn observe_captured(
        &self,
        now: u64,
        token: &crate::wallet::network_runtime::ExecutionToken,
        authority: roundtable::socket::hub::Authority,
        target: Option<(u64, u64)>,
    ) -> Result<BrowserTableInvitationSnapshot, BrowserError> {
        let _log_scope = self.developer_log().nostr_scope();
        self.observe_negotiated(now, token, authority, target)
    }

    fn try_review(&self) -> Result<MutexGuard<'_, ReviewState>, BrowserError> {
        match self.inner.try_lock() {
            Ok(state) => Ok(state),
            Err(std::sync::TryLockError::WouldBlock) => Err(BrowserError::Execution {
                status: crate::wallet::BrowserExecutionStatus::Deferred,
                details: "invitation review is busy".into(),
            }),
            Err(std::sync::TryLockError::Poisoned(_)) => {
                Err(invalid("invitation review requires reopening"))
            }
        }
    }
    fn check_target(&self) -> Result<Option<(u64, u64)>, BrowserError> {
        match self.check.try_lock() {
            Ok(check) => Ok(check.target()),
            Err(std::sync::TryLockError::WouldBlock) => Err(BrowserError::Execution {
                status: crate::wallet::BrowserExecutionStatus::Deferred,
                details: "invitation check is busy".into(),
            }),
            Err(std::sync::TryLockError::Poisoned(_)) => {
                Err(invalid("invitation check requires reopening"))
            }
        }
    }
    pub(super) fn from_bytes(
        bytes: Zeroizing<Vec<u8>>,
        network: BrowserNetwork,
    ) -> Result<Arc<Self>, BrowserError> {
        let invitation = validate_invitation(&bytes, network)?;
        let mut nonce = [0; 32];
        roundtable::entropy::fill(&mut nonce).map_err(core_error)?;
        let clock: Arc<dyn check::CheckClock> = Arc::new(check::MonotonicClock);
        let mut episode = check::CheckEpisode::default();
        let metadata = episode.project(clock.now()).1;
        let check = Arc::new(Mutex::new(episode));
        let paused = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let snapshot = BrowserTableInvitationSnapshot {
            review_id: hex(&nonce),
            attachment_digest: hex(&sha256::Hash::hash(&bytes).to_byte_array()),
            table_fingerprint: fingerprint(invitation.context()),
            table_name: invitation.name().to_owned(),
            founder_name: None,
            initial_member_name: None,
            network,
            seat_number: u32::from(invitation.identity.my_slot) + 1,
            threshold: u32::from(invitation.identity.threshold),
            participant_count: count_u32(invitation.identity.members),
            wallet_kind: invitation_wallet_kind(&invitation)?,
            formation_relay_urls: invitation.formation_relays().to_vec(),
            wallet_relay_urls: invitation.wallet_relays().to_vec(),
            founder_public: format!("{:x}", invitation.context().founder),
            local_decision: BrowserTableInvitationDecision::Undecided,
            status: BrowserTableInvitationStatus::NotStarted,
            check: metadata,
            canceled_seat: None,
            cancellation_id: None,
            durable: false,
            delivery: None,
        };
        Ok(Arc::new(Self {
            check: check.clone(),
            clock: clock.clone(),
            paused: paused.clone(),
            closed: std::sync::atomic::AtomicBool::new(false),
            developer_log: Mutex::new(DeveloperLogContext::default()),
            execution: Default::default(),

            relay_execution: Default::default(),
            inner: Mutex::new(ReviewState {
                check,
                clock,
                paused,
                negotiated_observer: None,
                negotiated_refusal: None,
                bytes: Some(bytes),
                invitation: Some(invitation),
                snapshot,
                observing: false,
                observer_generation: 0,
            }),
        }))
    }

    fn check_turn(
        &self,
        target: Option<(u64, u64)>,
    ) -> Result<Option<(u64, u64, Duration)>, BrowserError> {
        let mut check = self
            .check
            .lock()
            .map_err(|_| invalid("invitation check requires reopening"))?;
        if self.paused.load(std::sync::atomic::Ordering::Acquire) {
            check.pause();
        }
        if check.target() != target {
            return Err(crate::wallet::network_runtime::ExecutionError::Canceled.into());
        }
        if !check.can_observe() {
            return Ok(None);
        }
        let budget = check.turn_budget(self.clock.now());
        Ok(check.target().map(|(id, at)| (id, at, budget)))
    }

    fn check_progress(
        &self,
        id: u64,
        complete: bool,
        unavailable: bool,
        now: u64,
    ) -> Result<(), BrowserError> {
        self.check
            .lock()
            .map_err(|_| invalid("invitation check requires reopening"))?
            .progress(id, complete, unavailable, now, self.clock.now());
        Ok(())
    }

    fn check_failure(
        &self,
        id: u64,
        reason: BrowserTableInvitationCheckReason,
    ) -> Result<(), BrowserError> {
        self.check
            .lock()
            .map_err(|_| invalid("invitation check requires reopening"))?
            .fail(id, reason);
        Ok(())
    }

    fn developer_log(&self) -> DeveloperLogContext {
        self.developer_log
            .lock()
            .map(|context| context.clone())
            .unwrap_or_default()
    }

    fn lock(&self) -> Result<MutexGuard<'_, ReviewState>, BrowserError> {
        self.inner
            .lock()
            .map_err(|_| invalid("invitation review requires reopening"))
    }
}
impl ReviewState {
    fn project(&self) -> Result<BrowserTableInvitationSnapshot, BrowserError> {
        let mut check = self
            .check
            .lock()
            .map_err(|_| invalid("invitation check requires reopening"))?;
        if self.paused.load(std::sync::atomic::Ordering::Acquire) {
            check.pause();
        }
        let (status, mut metadata) = check.project(self.clock.now());
        let mut snapshot = self.snapshot.clone();
        if !matches!(
            snapshot.status,
            BrowserTableInvitationStatus::Canceled | BrowserTableInvitationStatus::Closed
        ) {
            snapshot.status = status;
        } else {
            metadata.remaining_millis = 0;
            metadata.reason = BrowserTableInvitationCheckReason::None;
        }
        snapshot.check = metadata;
        Ok(snapshot)
    }
    fn require_open(&self) -> Result<(), BrowserError> {
        if self.invitation.is_none() || self.snapshot.status == BrowserTableInvitationStatus::Closed
        {
            Err(invalid("invitation review is closed"))
        } else {
            Ok(())
        }
    }

}

pub(super) fn validate_invitation(
    bytes: &[u8],
    network: BrowserNetwork,
) -> Result<Invitation, BrowserError> {
    let encoding = app_files::invitation_encoding(bytes).map_err(|error| {
        if error == app_files::FileError::WrongKind {
            super::file_kind::wrong_file(true)
        } else {
            invalid("invitation exceeds its size bound")
        }
    })?;
    if encoding == app_files::InvitationEncoding::Legacy {
        return Err(invalid("this invitation uses the replaced formation protocol"));
    }
    let private = roundtable::table::negotiation::PrivateInvitation::decode(bytes)
        .map_err(|error| match error {
            roundtable::table::negotiation::Error::Unsupported => invalid(
                "this table type is unavailable in this build; use a build that supports the invitation's wallet type",
            ),
            other => core_error(other),
        })?;
    let invitation = Invitation::from_negotiated(private).map_err(core_error)?;
    let identity = &invitation.identity;
    // A closed label the host recognizes: the page holds tables on several networks and opens
    // the invitation where it belongs.
    if identity.network != network.roundtable() {
        return Err(invalid("invitation.wrong_network"));
    }
    if !supports_session_quorum(
        invitation_wallet_kind(&invitation)?,
        identity.members,
        identity.threshold,
    ) || identity.my_slot == 0
        || usize::from(identity.my_slot) >= identity.members
    {
        return Err(invalid("invitation is outside the supported mobile profile"));
    }
    validate_relays(invitation.formation_relays())?;
    validate_relays(invitation.wallet_relays())?;
    Ok(invitation)
}
pub(super) fn fingerprint(context: &Context) -> String {
    hex(&sha256::Hash::hash(&context.to_bytes()).to_byte_array())
}

#[derive(Clone)]
struct Record {
    negotiated_refusal: Option<RefusalEvidence>,
    context: Context,
    /// Verified display summary retained after confidential invitation disposal.
    table_name: String,
    initial_member_name: Option<String>,
    relays: RelaySets,
    slot: u8,
    decision: BrowserTableInvitationDecision,
    digest: [u8; 32],
    invitation: Option<Zeroizing<Vec<u8>>>,
    next_generation: u64,
    window_end: u64,
    owner: u8, // 0 decision only, 1 live member, 2 retained participant
    cursor: Option<u64>,
}

impl Record {
    fn from_review(
        review: &ReviewState,
        decision: BrowserTableInvitationDecision,
    ) -> Result<Self, BrowserError> {
        let invitation = review
            .invitation
            .as_ref()
            .ok_or_else(|| invalid("invitation review is closed"))?;
        let bytes = review
            .bytes
            .as_ref()
            .ok_or_else(|| invalid("invitation review is closed"))?;
        Ok(Self {
            negotiated_refusal: review.negotiated_refusal.clone(),
            context: invitation.context().clone(),
            table_name: invitation.name().to_owned(),
            initial_member_name: None,
            relays: invitation.relay_sets().clone(),
            slot: invitation.identity.my_slot,
            decision,
            digest: sha256::Hash::hash(bytes).to_byte_array(),
            invitation: Some(bytes.clone()),
            next_generation: 0,
            window_end: 0,




            owner: 0,
            cursor: None,

        })
    }
    fn encode(&self) -> Result<Zeroizing<Vec<u8>>, BrowserError> {
        let mut e = minicbor::Encoder::new(Vec::new());
        e.array(24)
            .and_then(|e| e.u8(6))
            .and_then(|e| e.bytes(&self.context.to_bytes()))
            .map_err(core_error)?;
        for relays in [self.relays.formation(), self.relays.wallet()] {
            e.array(relays.len() as u64).map_err(core_error)?;
            for relay in relays {
                e.str(relay).map_err(core_error)?;
            }
        }
        e.u8(self.slot)
            .and_then(|e| e.u8(decision_code(self.decision)))
            .and_then(|e| e.bytes(&self.digest))
            .map_err(core_error)?;
        encode_bytes(
            &mut e,
            self.invitation.as_ref().map(|value| value.as_slice()),
        )?;
        // Reserved v6 slots previously used by the direct-formation sender.
        e.null()
            .and_then(|e| e.bool(false))
            .and_then(|e| e.u64(0))
            .and_then(|e| e.u64(self.next_generation))
            .and_then(|e| e.u64(self.window_end))
            .and_then(|e| e.null())
            .and_then(|e| e.u8(0))
            .and_then(|e| e.array(0))
            .and_then(|e| e.null())
            .map_err(core_error)?;
        e.u8(self.owner).map_err(core_error)?;
        if let Some(cursor) = self.cursor {
            e.u64(cursor).map_err(core_error)?;
        } else {
            e.null().map_err(core_error)?;
        }
        e.u64(0).map_err(core_error)?;
        e.str(&self.table_name).map_err(core_error)?;
        encode_optional_string(&mut e, self.initial_member_name.as_deref())?;
        e.bool(true).map_err(core_error)?;
        encode_bytes(
            &mut e,
            self.negotiated_refusal
                .as_ref()
                .map(RefusalEvidence::encode)
                .as_deref(),
        )?;
        Ok(Zeroizing::new(e.into_writer()))
    }

    fn decode(bytes: &[u8], network: BrowserNetwork) -> Result<Self, BrowserError> {
        let mut d = minicbor::Decoder::new(bytes);
        let fields = d.array().map_err(core_error)?;
        let version = d.u8().map_err(core_error)?;
        if (fields, version) != (Some(24), 6) {
            return Err(invalid("unsupported decision record"));
        }
        let context = Context::from_bytes(d.bytes().map_err(core_error)?).map_err(core_error)?;
        if context.network != network.roundtable()
            || !supports_known_quorum(usize::from(context.members), context.threshold)
        {
            return Err(invalid("invitation record profile is invalid"));
        }
        let relays = RelaySets::new(decode_relay_list(&mut d)?, decode_relay_list(&mut d)?)
            .map_err(core_error)?;
        if roundtable::table::pump::relay_list_hash(relays.formation())
            != context.formation_relay_list_hash
            || roundtable::table::pump::relay_list_hash(relays.wallet())
                != context.wallet_relay_list_hash
        {
            return Err(invalid("invitation record relay commitment differs"));
        }
        let slot = d.u8().map_err(core_error)?;
        let decision = decode_decision(d.u8().map_err(core_error)?)?;
        let digest = d
            .bytes()
            .map_err(core_error)?
            .try_into()
            .map_err(core_error)?;
        let invitation = decode_bytes(&mut d)?.map(Zeroizing::new);
        d.null().map_err(core_error)?;
        if d.bool().map_err(core_error)? || d.u64().map_err(core_error)? != 0 {
            return Err(invalid("unsupported invitation delivery record"));
        }
        let next_generation = d.u64().map_err(core_error)?;
        let window_end = d.u64().map_err(core_error)?;
        d.null().map_err(core_error)?;
        if d.u8().map_err(core_error)? != 0 || d.array().map_err(core_error)? != Some(0) {
            return Err(invalid("unsupported invitation delivery record"));
        }
        d.null().map_err(core_error)?;
        let owner = d.u8().map_err(core_error)?;
        let cursor = if d.datatype().map_err(core_error)? == minicbor::data::Type::Null {
            d.null().map_err(core_error)?;
            None
        } else {
            Some(d.u64().map_err(core_error)?)
        };
        if d.u64().map_err(core_error)? != 0 {
            return Err(invalid("unsupported invitation delivery record"));
        }
        let table_name = d.str().map_err(core_error)?.to_owned();
        validate_table_name(&table_name)
            .map_err(|_| invalid("invitation record table name is invalid"))?;
        if roundtable::table::invitation::table_name_hash(&table_name) != context.name_hash {
            return Err(invalid("invitation record table name commitment differs"));
        }
        let initial_member_name = decode_optional_string(&mut d)?;
        validate_initial_member_name(initial_member_name.as_deref())?;
        if !d.bool().map_err(core_error)? {
            return Err(invalid("unsupported invitation format"));
        }
        let negotiated_refusal = decode_bytes(&mut d)?
            .map(|raw| RefusalEvidence::decode(&raw).map_err(core_error))
            .transpose()?;
        if d.position() != bytes.len()
            || owner > 3
            || u16::from(slot) >= context.members
            || negotiated_refusal
                .as_ref()
                .is_some_and(|proof| proof.setup() != context.session_id)
        {
            return Err(invalid("invitation record is inconsistent"));
        }
        if let Some(bytes) = &invitation {
            let invite = validate_invitation(bytes, network)?;
            if invite.context() != &context
                || invite.identity.my_slot != slot
                || sha256::Hash::hash(bytes).to_byte_array() != digest
            {
                return Err(invalid("accepted invitation capsule differs"));
            }
        }
        Ok(Self {
            negotiated_refusal,
            context,
            table_name,
            initial_member_name,
            relays,
            slot,
            decision,
            digest,
            invitation,
            next_generation,
            window_end,
            owner,
            cursor,

        })
    }
}

fn encode_bytes(
    e: &mut minicbor::Encoder<Vec<u8>>,
    bytes: Option<&[u8]>,
) -> Result<(), BrowserError> {
    if let Some(bytes) = bytes {
        e.bytes(bytes).map_err(core_error)?;
    } else {
        e.null().map_err(core_error)?;
    }
    Ok(())
}
fn decode_bytes(d: &mut minicbor::Decoder<'_>) -> Result<Option<Vec<u8>>, BrowserError> {
    if d.datatype().map_err(core_error)? == minicbor::data::Type::Null {
        d.null().map_err(core_error)?;
        Ok(None)
    } else {
        Ok(Some(d.bytes().map_err(core_error)?.to_vec()))
    }
}
fn decision_code(decision: BrowserTableInvitationDecision) -> u8 {
    match decision {
        BrowserTableInvitationDecision::Undecided => 0,
        BrowserTableInvitationDecision::AcceptedPending => 1,
        BrowserTableInvitationDecision::AcceptedInstalled => 2,
        BrowserTableInvitationDecision::Rejected => 3,
    }
}
fn decode_decision(code: u8) -> Result<BrowserTableInvitationDecision, BrowserError> {
    match code {
        0 => Ok(BrowserTableInvitationDecision::Undecided),
        1 => Ok(BrowserTableInvitationDecision::AcceptedPending),
        2 => Ok(BrowserTableInvitationDecision::AcceptedInstalled),
        3 => Ok(BrowserTableInvitationDecision::Rejected),
        _ => Err(invalid("invalid invitation decision")),
    }
}
struct DecisionState {
    negotiated_owners: BTreeMap<String, Participant>,
    clocks: BTreeMap<String, roundtable::table::delivery_clock::DeliveryClock>,
    store: DecisionStore,
    network: BrowserNetwork,
    records: BTreeMap<String, Record>,
    sender_epoch: u64,
    drive_in_flight: bool,
    pending_review: Option<std::sync::Weak<BrowserTableInvitationReview>>,
    last_served: String,
}

pub struct BrowserTableInvitationDecisions {
    acceptance_probe: Mutex<Option<AcceptanceProbe>>,
    inner: Mutex<DecisionState>,
    execution: crate::wallet::network_runtime::ExecutionBinding,
    relay_execution: super::relay_execution::RelayExecution,
    developer_log: Mutex<DeveloperLogContext>,
}

impl BrowserTableInvitationDecisions {
    /// Adopt this invitation owner independently from wallet/session work.
    pub fn set_execution(
        &self,
        execution: Arc<crate::wallet::BrowserExecutionHandle>,
    ) -> Result<(), BrowserError> {
        self.execution.adopt(execution.token())
    }
    /// Revoke before draining workers; this does not acquire the review/store lock.
    pub fn revoke_execution(&self) {
        self.execution.revoke();
    }

    pub fn open(
        directory: String,
        decision_custody_fd: i32,
        network: BrowserNetwork,
    ) -> Result<Arc<Self>, BrowserError> {
        BrowserTableInvitationDecisionsOpenJob::new(
            directory,
            decision_custody_fd,
            network,
            crate::wallet::BrowserExecutionHandle::new(None),
        )?
        .wait()
    }

    /// Attach the app's optional developer journal without changing durable decisions.
    pub fn set_developer_log(&self, log: Arc<BrowserTableDeveloperLog>) {
        if let Ok(mut context) = self.developer_log.lock() {
            *context = log.context(None);
        }
    }

    /// Apply locally retained decisions/cancellation before enabling review actions.
    pub fn reconcile_review(
        &self,
        review: Arc<BrowserTableInvitationReview>,
        now: u64,
    ) -> Result<BrowserTableInvitationSnapshot, BrowserError> {
        let execution = self.execution.capture()?;
        let mut state = self.lock()?;
        let mut review = review.lock()?;
        Self::reconcile_locked(&mut state, &mut review, now, &execution)
    }

    /// Persist cancellation and this invitation seat's automatic receipt together.
    pub fn persist_observation(
        &self,
        review: Arc<BrowserTableInvitationReview>,
        now: u64,
    ) -> Result<BrowserTableInvitationSnapshot, BrowserError> {
        let execution = self.execution.capture()?;
        let mut state = self.lock()?;
        let mut review = review.lock()?;
        Self::observation_locked(&mut state, &mut review, now, &execution)
    }

    /// Commit consent only. Runtime custody and JOIN are created by completeAcceptance.
    pub fn accept(
        &self,
        review: Arc<BrowserTableInvitationReview>,
        now: u64,
    ) -> Result<BrowserTableInvitationSnapshot, BrowserError> {
        self.accept_named(review, None, now)
    }

    /// Save the exact initial own-name choice atomically with consent, before custody or JOIN.
    pub fn accept_named(
        &self,
        review: Arc<BrowserTableInvitationReview>,
        initial_member_name: Option<String>,
        now: u64,
    ) -> Result<BrowserTableInvitationSnapshot, BrowserError> {
        let execution = self.execution.capture()?;
        validate_initial_member_name(initial_member_name.as_deref())?;
        self.decide(
            review,
            BrowserTableInvitationDecision::AcceptedPending,
            initial_member_name,
            now,
            &execution,
        )
    }

    pub fn reject(
        &self,
        review: Arc<BrowserTableInvitationReview>,
        now: u64,
    ) -> Result<BrowserTableInvitationSnapshot, BrowserError> {
        let execution = self.execution.capture()?;
        self.decide(
            review,
            BrowserTableInvitationDecision::Rejected,
            None,
            now,
            &execution,
        )
    }

    /// Read public setup details from the retained, validated acceptance capsule.
    pub fn pending_acceptance(
        &self,
    ) -> Result<Option<BrowserTablePendingAcceptance>, BrowserError> {
        let state = self.lock()?;
        Self::pending_acceptance_locked(&state)
    }

    /// Resume exactly the pending accepted capsule; existing unrelated identity is never replaced.
    pub fn complete_acceptance(
        &self,
        runtime_home: String,
        runtime_custody_fd: i32,
        now: u64,
    ) -> Result<Arc<BrowserTableSession>, BrowserError> {
        let execution = self.execution.capture()?;
        let (id, initial) = {
            let state = self.lock()?;
            state
                .records
                .iter()
                .find(|(_, record)| {
                    record.decision == BrowserTableInvitationDecision::AcceptedPending
                        && record.negotiated_refusal.is_none()
                })
                .map(|(id, record)| (id.clone(), record.clone()))
                .ok_or_else(|| invalid("no pending invitation acceptance"))?
        };
        self.complete_negotiated_acceptance(
            id,
            initial,
            runtime_home,
            runtime_custody_fd,
            now,
            &execution,
        )
    }

    /// Copy terminal notice authority durably before Android detaches the canceled runtime.
    pub fn retire_canceled(
        &self,
        session: Arc<BrowserTableSession>,
        now: u64,
    ) -> Result<BrowserTableRetirementReceipt, BrowserError> {
        let execution = self.execution.capture()?;
        let mut state = self.lock()?;
        let mut member = session.lock()?;
        let _invocation = execution.begin()?;
        state.retire_negotiated_member(&mut member, now)
    }

    pub fn notification_snapshot(
        &self,
        now: u64,
    ) -> Result<BrowserTableNotificationSnapshot, BrowserError> {
        let mut state = self.lock()?;
        state.refresh_lifecycles(now)?;
        Ok(state.notifications(now))
    }

    /// Release sockets without renewing or discarding any durable delivery obligation.
    pub fn pause_notifications(&self) -> Result<(), BrowserError> {
        self.execution.revoke();
        // Teardown remains available after an uncertain write; all stateful APIs
        // require reopening before they can expose cached facts or perform I/O.
        let mut state = self
            .inner
            .lock()
            .map_err(|_| invalid("invitation decisions require reopening"))?;
        Self::pause_locked(&mut state);
        Ok(())
    }

    /// Resume sockets only. Lifecycle transitions never renew persisted episodes.
    pub fn resume_notifications(
        &self,
        now: u64,
    ) -> Result<BrowserTableNotificationSnapshot, BrowserError> {
        let execution = self.execution.capture()?;
        let mut state = self.lock()?;
        let _invocation = execution.begin()?;
        state.refresh_lifecycles(now)?;
        Ok(state.notifications(now))
    }
    /// A deliberate retry may reopen collecting work, never finalization or stop.
    pub fn retry_notifications(
        &self,
        context_fingerprint: String,
        now: u64,
    ) -> Result<BrowserTableNotificationSnapshot, BrowserError> {
        let execution = self.execution.capture()?;
        let mut state = self.lock()?;
        let _invocation = execution.begin()?;
        Self::retry_locked(&mut state, &context_fingerprint, now)
    }

    pub fn drive_notifications(
        &self,
        now: u64,
    ) -> Result<BrowserTableNotificationSnapshot, BrowserError> {
        relay_jobs::drive_sync(self, now)
    }
}

impl BrowserTableInvitationDecisions {
    fn pending_acceptance_locked(
        state: &DecisionState,
    ) -> Result<Option<BrowserTablePendingAcceptance>, BrowserError> {
        state
            .records
            .iter()
            .find(|(_, record)| {
                record.decision == BrowserTableInvitationDecision::AcceptedPending
                    && record.negotiated_refusal.is_none()
            })
            .map(|(id, record)| {
                let bytes = record
                    .invitation
                    .as_deref()
                    .ok_or_else(|| invalid("accepted invitation capsule is missing"))?;
                let invitation = validate_invitation(bytes, state.network)?;
                if invitation.context() != &record.context
                    || invitation.identity.my_slot != record.slot
                    || sha256::Hash::hash(bytes).to_byte_array() != record.digest
                {
                    return Err(invalid("accepted invitation capsule differs"));
                }
                Ok(BrowserTablePendingAcceptance {
                    decision_id: id[2..].to_owned(),
                    table_fingerprint: fingerprint(&record.context),
                    network: state.network,
                    seat_number: u32::from(record.slot) + 1,
                    table_name: record.table_name.clone(),
                    threshold: u32::from(record.context.threshold),
                    participant_count: u32::from(record.context.members),
                    initial_member_name: record.initial_member_name.clone(),
                    wallet_kind: invitation_wallet_kind(&invitation)?,
                })
            })
            .transpose()
    }

    fn retry_locked(
        state: &mut DecisionState,
        context_fingerprint: &str,
        now: u64,
    ) -> Result<BrowserTableNotificationSnapshot, BrowserError> {
        state.retry_negotiated(context_fingerprint, now)?;
        Ok(state.notifications(now))
    }

    fn developer_log(&self) -> DeveloperLogContext {
        self.developer_log
            .lock()
            .map(|context| context.clone())
            .unwrap_or_default()
    }

    fn lock(&self) -> Result<MutexGuard<'_, DecisionState>, BrowserError> {
        let mut state = self
            .inner
            .lock()
            .map_err(|_| invalid("invitation decisions require reopening"))?;
        state.require_store()?;
        Ok(state)
    }
    fn decide(
        &self,
        review: Arc<BrowserTableInvitationReview>,
        choice: BrowserTableInvitationDecision,
        initial_member_name: Option<String>,
        now: u64,
        execution: &crate::wallet::network_runtime::ExecutionToken,
    ) -> Result<BrowserTableInvitationSnapshot, BrowserError> {
        self.decide_with_installation(review, choice, initial_member_name, now, execution)
    }
    fn decide_with_installation(
        &self,
        review: Arc<BrowserTableInvitationReview>,
        choice: BrowserTableInvitationDecision,
        initial_member_name: Option<String>,

        now: u64,
        execution: &crate::wallet::network_runtime::ExecutionToken,
    ) -> Result<BrowserTableInvitationSnapshot, BrowserError> {
        let pending_review = Arc::downgrade(&review);
        let mut state = self.lock()?;
        let mut review = review.lock()?;
        Self::decide_locked(
            &mut state,
            &mut review,
            pending_review,
            choice,
            initial_member_name,
            now,
            execution,
        )
    }
    fn reconcile_locked(
        state: &mut DecisionState,
        review: &mut ReviewState,
        _now: u64,
        execution: &crate::wallet::network_runtime::ExecutionToken,
    ) -> Result<BrowserTableInvitationSnapshot, BrowserError> {
        let _invocation = execution.begin()?;
        state.reconcile(review)?;
        review.project()
    }
    fn observation_locked(
        state: &mut DecisionState,
        review: &mut ReviewState,
        now: u64,
        execution: &crate::wallet::network_runtime::ExecutionToken,
    ) -> Result<BrowserTableInvitationSnapshot, BrowserError> {
        let _invocation = execution.begin()?;
        review.require_open()?;
        state.save_negotiated_observation(review, now)?;
        state.reconcile(review)?;
        review.project()
    }
    // Shared by synchronous compatibility calls and the retained worker. The
    // caller holds the exact original store/review; this helper never recaptures authority.
    #[allow(clippy::too_many_arguments)]
    fn decide_locked(
        state: &mut DecisionState,
        review: &mut ReviewState,
        pending_review: std::sync::Weak<BrowserTableInvitationReview>,
        choice: BrowserTableInvitationDecision,
        initial_member_name: Option<String>,

        now: u64,
        execution: &crate::wallet::network_runtime::ExecutionToken,
    ) -> Result<BrowserTableInvitationSnapshot, BrowserError> {
        state.reconcile(review)?;
        let desired = Record::from_review(review, choice)?;
        let prior = review.snapshot.local_decision;
        if prior != BrowserTableInvitationDecision::Undecided {
            let same = prior == choice
                || (choice == BrowserTableInvitationDecision::AcceptedPending
                    && prior == BrowserTableInvitationDecision::AcceptedInstalled);
            if !same {
                return Err(invalid("the invitation already has the opposite decision"));
            }
            if choice == BrowserTableInvitationDecision::AcceptedPending
                && review.snapshot.initial_member_name != initial_member_name
            {
                return Err(invalid("the initial member name is already committed"));
            }
            if choice == BrowserTableInvitationDecision::AcceptedPending {
                let id = record_name_for(&state.store, &desired.context, desired.slot, false);
                let saved = state
                    .records
                    .get(&id)
                    .ok_or_else(|| invalid("saved acceptance is missing"))?;
            }
            if prior == BrowserTableInvitationDecision::AcceptedPending {
                state.pending_review = Some(pending_review);
            }
            return review.project();
        }
        if review.negotiated_refusal.is_some() {
            return Err(invalid("the invitation table was canceled"));
        }
        if choice == BrowserTableInvitationDecision::AcceptedPending
            && state.records.values().any(|record| {
                record.decision == choice
                    && record.negotiated_refusal.is_none()
            })
        {
            return Err(invalid("another invitation acceptance is pending"));
        }
        let _invocation = execution.begin()?;
        state.require_decision_capacity()?;
        let mut record = Record::from_review(review, choice)?;
        record.initial_member_name = initial_member_name;
        let id = record_name_for(&state.store, &record.context, record.slot, false);
        state.save(&id, record)?;
        // Save the decision before preparing a public refusal. Reopening resumes the same owner.
        if choice == BrowserTableInvitationDecision::Rejected {
            state.prepare_negotiated_owner(&id, now)?;
        }
        if choice == BrowserTableInvitationDecision::AcceptedPending {
            state.pending_review = Some(pending_review);
        }
        state.reconcile(review)?;
        review.project()
    }
}

impl DecisionState {
    fn require_store(&mut self) -> Result<(), BrowserError> {
        if let Err(error) = self.store.require_certain() {
            self.sender_epoch = self.sender_epoch.saturating_add(1);
            return Err(error);
        }
        Ok(())
    }
    /// Commit deadline transitions without requiring a socket turn or an app command.
    fn refresh_lifecycles(&mut self, now: u64) -> Result<(), BrowserError> {
        let ids: Vec<_> = self
            .records
            .iter()
            .filter(|(_, record)| record.owner == 2)
            .map(|(id, _)| id.clone())
            .collect();
        for id in ids {
            self.refresh_lifecycle(&id, now)?;
        }
        Ok(())
    }

    /// Refresh one current owner. A retained walk must not revive a record that
    /// was retired or handed to a member between its steps.
    fn refresh_lifecycle(&mut self, id: &str, now: u64) -> Result<(), BrowserError> {
        if !self.records.get(id).is_some_and(|record| record.owner == 2) {
            return Ok(());
        }
        let at = self
            .clocks
            .entry(id.to_owned())
            .or_default()
            .effective_unix(now)
            .map_err(|_| invalid("delivery clock requires reopening"))?;
        let mut record = self.records[id].clone();
        if at > record.cursor.unwrap_or(0) {
            record.cursor = Some(at);
            self.save(id, record)?;
        }
        Ok(())
    }

    fn reconcile(&self, review: &mut ReviewState) -> Result<(), BrowserError> {
        review.require_open()?;
        if review.snapshot.network != self.network {
            return Err(invalid("invitation decisions belong to another network"));
        }
        let invitation = review
            .invitation
            .as_ref()
            .ok_or_else(|| invalid("invitation review is closed"))?;
        let id = record_name_for(
            &self.store,
            invitation.context(),
            invitation.identity.my_slot,
            false,
        );
        if let Some(record) = self.records.get(&id) {
            if record.digest != [0; 32]
                && sha256::Hash::hash(
                    review
                        .bytes
                        .as_ref()
                        .ok_or_else(|| invalid("invitation review is closed"))?,
                )
                .to_byte_array()
                    != record.digest
            {
                return Err(invalid(
                    "invitation bytes differ from the committed decision",
                ));
            }
            review.snapshot.local_decision = record.decision;
            review.snapshot.initial_member_name = record.initial_member_name.clone();
            review.snapshot.durable = true;
            if let Some(proof) = &record.negotiated_refusal {
                review.set_negotiated_refusal(proof.clone(), true);
            }
        }
        Ok(())
    }

    fn require_decision_capacity(&self) -> Result<(), BrowserError> {
        if self
            .records
            .keys()
            .filter(|name| name.starts_with("d-"))
            .count()
            >= MAX_DECISIONS
        {
            return Err(invalid("invitation decision capacity is full"));
        }
        Ok(())
    }
    fn save(&mut self, id: &str, record: Record) -> Result<(), BrowserError> {
        let bytes = record.encode()?;
        if let Some(previous) = self.records.get(id) {
            if previous.encode()?.as_slice() == bytes.as_slice() {
                return Ok(());
            }
        }
        self.store
            .write(id, &bytes, self.records.contains_key(id))?;
        self.records.insert(id.to_owned(), record);
        Ok(())
    }
    fn notifications(&self, now: u64) -> BrowserTableNotificationSnapshot {
        let records = self.negotiated_notifications(now);
        let (retained_recovery_execution, recovery_count, recovery_runnable) =
            self.retained_negotiated_recovery_execution(now);
        BrowserTableNotificationSnapshot {
            pending_count: count_u32(records.iter().filter(|r| r.pending).count() + recovery_count),
            runnable: records.iter().any(|r| r.runnable) || recovery_runnable,
            retry_at: records
                .iter()
                .filter(|r| r.runnable)
                .filter_map(|r| r.retry_at)
                .chain(
                    retained_recovery_execution
                        .as_ref()
                        .and_then(|e| e.next_wake_unix),
                )
                .min(),
            records,
            retained_recovery_execution,
        }
    }
}

fn record_name_for(store: &DecisionStore, context: &Context, slot: u8, observed: bool) -> String {
    let mut bytes = context.to_bytes();
    bytes.push(if observed { 0 } else { slot });
    format!("{}{}", if observed { "o-" } else { "d-" }, store.id(&bytes))
}

impl BrowserTableInvitationDecisions {
    fn pause_locked(state: &mut DecisionState) {
        state.negotiated_owners.clear();
        state.sender_epoch = state.sender_epoch.saturating_add(1);
    }
}
