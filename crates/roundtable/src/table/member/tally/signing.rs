use super::*;
use crate::elapsed::Deadline as NativeDeadline;
use crate::store::orderings::nonce_domain_read::{DomainObservation, DomainRead, Reader};
use crate::{
    motion::signing_context::Checked,
    store::{fixed_acts::Act, nonce_domain, orderings::journal_worker},
    table::tally_signing::{
        self, EnterFlight, Entered, Private, Reserved, SaveFlight, SaveIncomplete, Signer,
    },
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum MaterialStage {
    Prepare,
    Bind,
    Enter(u8),
    Compute(u8),
}
impl MaterialStage {
    fn bytes(self) -> [u8; 2] {
        match self {
            Self::Prepare => [0, 0],
            Self::Bind => [1, 0],
            Self::Enter(i) => [2, i],
            Self::Compute(i) => [3, i],
        }
    }
}

/// Detached test-support read metadata; not an invocation or freshness permit.
#[cfg(any(test, feature = "test-support"))]
pub type SigningReadObservation = ([u8; 32], [u8; 32], NativeDeadline, &'static str, bool);

/// What one signing attempt did and how it ended.
///
/// A measurement for the people running a table, asked for in
/// `SINGLE_ATTEMPT_DESIGN_NOTE_2026-11-15.md` (section 10.1). Nothing reads it
/// to decide anything, it is kept in memory only, and it holds no secret: the
/// payment, the session's proposer seat, step names and times.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TallyAttemptRecord {
    /// The payment.
    pub txid: bitcoin::Txid,
    /// The seat that started the session this attempt belongs to.
    pub proposer: u8,
    /// `false` when the attempt began (its clock started); `true` when it ended.
    pub ended: bool,
    /// How it ended: `finished`, or the first reason it could not go on
    /// (`deadline`, `relay_connection`, `host_signal`, `session_ended`, ...).
    /// Empty for a beginning.
    pub ending: &'static str,
    /// The kind of error that failed its exchange with the relays, if one did
    /// (`transport`, `incomplete`, `closed`, ...). Empty otherwise.
    pub exchange_failure: &'static str,
    /// The error the turn that ended it returned, if one did.
    pub error: Option<String>,
    /// Milliseconds from the clock's start.
    pub elapsed_ms: u32,
    /// The limit the attempt ran under, in milliseconds.
    pub limit_ms: u32,
    /// Each step it reached and when, in milliseconds from the start.
    pub steps: Vec<(&'static str, u32)>,
    /// Signing components saved.
    pub components: u8,
}
pub(super) type AttemptLog =
    std::sync::Arc<std::sync::Mutex<std::collections::VecDeque<TallyAttemptRecord>>>;
const ATTEMPT_RECORDS: usize = 32;
const ATTEMPT_STEPS: usize = 48;

/// Kept with a live attempt; writes its ending when the attempt is dropped,
/// wherever that happens.
pub(super) struct Trace {
    log: AttemptLog,
    txid: bitcoin::Txid,
    proposer: u8,
    started: crate::clock::Instant,
    limit_ms: u32,
    steps: Vec<(&'static str, u32)>,
    components: u8,
    why: Option<&'static str>,
    failure: Option<&'static str>,
    ending: Option<&'static str>,
    error: Option<String>,
}
impl Trace {
    fn begin(log: &AttemptLog, txid: bitcoin::Txid, proposer: u8, limit_ms: u32) -> Self {
        let trace = Self {
            log: log.clone(),
            txid,
            proposer,
            started: crate::clock::Instant::now(),
            limit_ms,
            steps: Vec::new(),
            components: 0,
            why: None,
            failure: None,
            ending: None,
            error: None,
        };
        trace.push(false, "");
        trace
    }
    fn elapsed_ms(&self) -> u32 {
        u32::try_from(self.started.elapsed().as_millis()).unwrap_or(u32::MAX)
    }
    fn push(&self, ended: bool, ending: &'static str) {
        let Ok(mut log) = self.log.lock() else { return };
        if log.len() == ATTEMPT_RECORDS {
            log.pop_front();
        }
        log.push_back(TallyAttemptRecord {
            txid: self.txid,
            proposer: self.proposer,
            ended,
            ending,
            exchange_failure: self.failure.unwrap_or(""),
            error: self.error.clone(),
            elapsed_ms: self.elapsed_ms(),
            limit_ms: self.limit_ms,
            steps: self.steps.clone(),
            components: self.components,
        });
    }
    fn mark(
        &mut self,
        step: &'static str,
        components: u8,
        why: Option<&'static str>,
        failure: Option<&'static str>,
    ) {
        self.why = why;
        if failure.is_some() {
            self.failure = failure;
        }
        self.components = components;
        if self.steps.last().is_none_or(|(last, _)| *last != step)
            && self.steps.len() < ATTEMPT_STEPS
        {
            self.steps.push((step, self.elapsed_ms()));
        }
    }
    /// The first ending named stands.
    pub(super) fn end(&mut self, ending: &'static str) {
        self.ending.get_or_insert(ending);
    }
    fn fail(&mut self, error: String) {
        self.error.get_or_insert(error);
    }
}
impl Drop for Trace {
    fn drop(&mut self) {
        let ending = self
            .ending
            .or(self.why)
            .unwrap_or(if self.elapsed_ms() >= self.limit_ms {
                "deadline"
            } else if self.error.is_some() {
                "error"
            } else {
                "dropped"
            });
        self.push(true, ending);
    }
}

pub(super) struct Signing {
    trace: Trace,
    id: [u8; 32],
    txid: bitcoin::Txid,
    proposer: u8,
    exchange: Option<Exchange<RuntimeLink>>,
    reserved: Option<Reserved>,
    claimed: Option<Box<tally_signing::ClaimedVector>>,
    reconciled: Option<(
        Box<tally_signing::ReconciledVector>,
        std::sync::Arc<dyn nonce_marker::NonceMarker>,
    )>,
    confirming: Option<Box<tally_signing::Confirming<RuntimeLink>>>,
    private: Option<Private<RuntimeLink>>,
    entered: Option<(Entered, journal_worker::Reservation)>,
    material: Option<(MaterialStage, Box<DomainObservation>)>,
}

// Only one journal position can be owned at a time. Even a failed Saved write
// retains its exact public output here until explicit same-history recovery.
#[expect(
    clippy::large_enum_variant,
    reason = "One completion slot must retain computed public output even on failed save; do not allocate to report failure."
)]
pub(super) enum Completion {
    SupplyRead(Box<super::supply_material::Work>),
    SupplyDomain {
        flight: crate::store::orderings::DomainFlight,
        queued: Option<Box<super::supply_material::Queued>>,
    },
    DomainRead {
        id: [u8; 32],
        runtime: [u8; 32],
        stage: MaterialStage,
        flight: Box<DomainRead>,
    },
    Approval(Box<crate::store::orderings::ApprovalPreparation>),
    Proposer(Box<crate::store::orderings::ProposerPreparation>),
    ProposerOutput(Txid, Box<crate::store::orderings::ProposerOutputFlight>),
    ProposerQueue(Box<crate::store::orderings::proposer_queue_job::Job>),
    HeldQueue(Box<crate::store::orderings::proposer_queue_job::Recovery>),
    ProposerPublication(
        Txid,
        Box<crate::store::orderings::ProposerPublicationFlight>,
    ),
    HeldPublication(Box<crate::store::orderings::ProposerPublicPublication>),
    HeldProposer {
        public: Box<crate::store::orderings::ProposerPublicOutput>,
        cause: crate::table::fixed_signing::Error,
    },
    RepairConsent(Box<crate::store::orderings::RepairingApproval>),
    RepairInbox(Box<super::approval_recovery::Work>),
    Preparation {
        id: [u8; 32],
        flight: Box<tally_signing::PreparationFlight>,
        marker: std::sync::Arc<dyn nonce_marker::NonceMarker>,
    },
    Binding {
        id: [u8; 32],
        flight: Box<tally_signing::BindingFlight>,
        marker: std::sync::Arc<dyn nonce_marker::NonceMarker>,
    },
    Reservation {
        id: [u8; 32],
        flight: Box<tally_signing::ReservationFlight>,
        marker: std::sync::Arc<dyn nonce_marker::NonceMarker>,
    },
    PrivateConfirmation {
        id: [u8; 32],
        flight: Box<tally_signing::ConfirmationFlight>,
    },
    PublicApproval(Box<crate::store::orderings::FixedApprovalFlight>),
    OwnUse(Box<super::own_use::Work>),
    Enter {
        id: [u8; 32],
        flight: EnterFlight,
    },
    Save {
        id: [u8; 32],
        flight: SaveFlight,
    },
    Held(SaveIncomplete),
    Failed,
    Checkpoint(crate::store::orderings::CheckpointFlight),
    Observation(tally_exchange::ObservationFlight),
    Peer(tally_exchange::PeerJob),
    Notice(crate::store::orderings::NoticeAcceptanceFlight),
    Maintenance {
        flight: crate::table::tally_supply::MaintenanceFlight,
        marker: std::sync::Arc<dyn nonce_marker::NonceMarker>,
    },
    Allocation {
        attempt: [u8; 32],
        flight: Box<crate::table::tally_supply::AllocationFlight>,
        marker: std::sync::Arc<dyn nonce_marker::NonceMarker>,
    },
    Generation {
        attempt: [u8; 32],
        flight: crate::table::tally_supply::GenerationFlight,
    },
    Activation {
        runtime: [u8; 32],
        header: [u8; 32],
        checkpoint: [u8; 32],
        flight: crate::store::orderings::SupplyFlight,
    },
}
#[cfg(any(any(test, feature = "test-support"), debug_assertions))]
impl Completion {
    fn trace_kind(&self) -> &'static str {
        match self {
            Self::SupplyRead(_) => "supply_read",
            Self::SupplyDomain { .. } => "supply_domain",
            Self::DomainRead { stage, .. } => match stage {
                MaterialStage::Prepare => "domain_prepare",
                MaterialStage::Bind => "domain_bind",
                MaterialStage::Enter(_) => "domain_enter",
                MaterialStage::Compute(_) => "domain_compute",
            },
            Self::Approval(_) => "approval",
            Self::Proposer(_) => "proposer",
            Self::ProposerOutput(..) => "proposer_output",
            Self::ProposerQueue(_) => "proposer_queue",
            Self::HeldQueue(_) => "held_queue",
            Self::ProposerPublication(..) => "proposer_publication",
            Self::HeldPublication(_) => "held_publication",
            Self::HeldProposer { .. } => "held_proposer",
            Self::RepairConsent(_) => "repair_consent",
            Self::RepairInbox(_) => "repair_inbox",
            Self::Preparation { .. } => "preparation",
            Self::Binding { .. } => "binding",
            Self::Reservation { .. } => "reservation",
            Self::PrivateConfirmation { .. } => "private_confirmation",
            Self::PublicApproval(_) => "public_approval",
            Self::OwnUse(_) => "own_use",
            Self::Enter { .. } => "enter",
            Self::Save { .. } => "save",
            Self::Held(_) => "held",
            Self::Failed => "failed",
            Self::Checkpoint(_) => "checkpoint",
            Self::Observation(_) => "observation",
            Self::Peer(_) => "peer",
            Self::Notice(_) => "notice",
            Self::Maintenance { .. } => "maintenance",
            Self::Allocation { .. } => "allocation",
            Self::Generation { .. } => "generation",
            Self::Activation { .. } => "activation",
        }
    }
}
#[cfg(test)]
std::thread_local! {
    static PANIC_ADOPTION: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static MATERIAL_READER: std::cell::RefCell<Option<([u8; 32], MaterialStage, Reader)>> = const { std::cell::RefCell::new(None) };
}

impl Signing {
    pub(super) fn id(&self) -> [u8; 32] {
        self.id
    }
    /// Note where the attempt is, for its record.
    pub(super) fn observe(&mut self) {
        let failure = self
            .private
            .as_ref()
            .and_then(|private| private.failure())
            .or_else(|| {
                self.exchange
                    .as_ref()
                    .and_then(|exchange| exchange.failure())
            });
        let (step, components, why) = if let Some(private) = &self.private {
            private.trace()
        } else if self.confirming.is_some() {
            ("recording", 0, None)
        } else if let Some(exchange) = &self.exchange {
            let step = match exchange.step_name() {
                "answered" if self.claimed.is_some() => "reserved",
                "answered" if self.reconciled.is_some() => "planned",
                step => step,
            };
            (step, 0, exchange.why_lost())
        } else {
            ("idle", 0, None)
        };
        self.trace.mark(step, components, why, failure);
    }
    /// Name how the attempt ends, before it is dropped. The first name stands.
    pub(super) fn ending(&mut self, ending: &'static str) {
        self.observe();
        self.trace.end(ending);
    }
    /// The attempt's own authority is gone for good: its deadline has passed,
    /// or its writer, flight or a required relay observation was revoked. It
    /// can reach neither the barrier nor another private step. Its journal
    /// records are unaffected, and its payment is refused as usual on its next
    /// turn, because a bound vector never restarts from the journal.
    pub(super) fn lost_authority(&self) -> bool {
        if let Some(exchange) = &self.exchange {
            return exchange.lost_authority();
        }
        if let Some(confirming) = &self.confirming {
            return !confirming.confirmation_live();
        }
        self.private
            .as_ref()
            .is_some_and(|private| !private.confirmation_live())
    }
}

impl Member {
    /// The signing attempts that began or ended since this was last called,
    /// oldest first. See [`TallyAttemptRecord`].
    pub fn take_tally_attempts(&mut self) -> Vec<TallyAttemptRecord> {
        let Some(state) = &self.tally else {
            return Vec::new();
        };
        state
            .attempts
            .lock()
            .map(|mut log| log.drain(..).collect())
            .unwrap_or_default()
    }
    /// Advisory scheduling only: resume a completed original checkpoint receipt
    /// before ordinary courier work. Neither queued wire data nor an owed
    /// storage completion can take this priority.
    pub fn tally_signing_receipt_ready(&self) -> bool {
        self.receive_job.is_none()
            && self.tally.as_ref().is_some_and(|state| {
                state.completion.is_none()
                    && state
                        .live
                        .as_ref()
                        .and_then(|live| live.signing.as_ref())
                        .and_then(|running| running.exchange.as_ref())
                        .is_some_and(Exchange::signing_receipt_ready)
            })
    }

    /// Scheduling metadata only: whether `poll_tally_signing_read` would step an
    /// open signing read now. Memory only: no SQL, no file, no permission.
    pub fn tally_signing_read_pollable(&self) -> bool {
        self.receive_job.is_none()
            && self.tally.as_ref().is_some_and(|s| {
                s.completion.is_none()
                    && s.live
                        .as_ref()
                        .and_then(|l| l.signing.as_ref())
                        .and_then(|r| r.exchange.as_ref())
                        .is_some_and(|e| e.public_read_pending())
            })
    }

    /// Poll only an already-open signing exchange's nonblocking public work.
    /// Stop at recovered/confirmed network evidence: binding, confirmation
    /// writes and private entry still belong to the ordinary signing turn.
    /// Any received checkpoint write must finish under the original host token
    /// before another poll. No owner, attempt or deadline is replaced here.
    pub fn poll_tally_signing_read(&mut self, now: u64) -> Result<bool, SpendError> {
        if !self.tally_signing_read_pollable() {
            return Ok(false);
        }
        self.ensure_usable()?;
        self.validate_tally_policy()?;
        let state = self.tally.as_mut().ok_or(SpendError::NotFormed)?;
        let exchange = state
            .live
            .as_mut()
            .and_then(|l| l.signing.as_mut())
            .and_then(|r| r.exchange.as_mut())
            .ok_or(SpendError::Signing)?;
        let result = exchange_progress(
            exchange,
            &mut self.ledger,
            &self.publisher,
            now,
            &mut self.runtime,
            &mut state.completion,
        );
        // Record the step this poll reached when it reached it, for the attempt's
        // record (`Signing::observe`). A measurement only; nothing decides by it.
        if let Some(signing) = state.live.as_mut().and_then(|live| live.signing.as_mut()) {
            signing.observe();
        }
        // Protocol failure poisons this exact exchange. The ordinary payment
        // turn reports the refusal and retires its continuation; no retry or
        // substitute signing session is started by this public poll.
        match result {
            Err(tally_exchange::Error::Storage(error)) => Err(error.into()),
            _ => Ok(true),
        }
    }

    /// Fixture metadata for the original signing read; contains no permission.
    #[cfg(any(test, feature = "test-support"))]
    pub fn tally_test_signing_read(&self) -> Option<SigningReadObservation> {
        let running = self.tally.as_ref()?.live.as_ref()?.signing.as_ref()?;
        let (attempt, end, phase, current) = running.exchange.as_ref()?.test_read_state();
        Some((running.id, attempt, end, phase, current))
    }

    /// In-memory scheduling metadata only: no SQL, key material or permission.
    #[cfg(test)]
    pub(crate) fn tally_test_handoff_timing(&self) -> String {
        let state = self.tally.as_ref().unwrap();
        let original = state
            .live
            .as_ref()
            .and_then(|l| l.signing.as_ref())
            .and_then(|s| {
                s.claimed
                    .as_ref()
                    .map(|v| v.test_view())
                    .or_else(|| s.reconciled.as_ref().map(|(v, _)| v.test_view()))
            });
        format!(
            "original={:?} current={:?}",
            original.map(View::test_timing),
            state.view.as_ref().map(View::test_timing)
        )
    }

    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_reservation_finished(&self, id: [u8; 32]) -> bool {
        self.tally
            .as_ref()
            .and_then(|s| s.live.as_ref())
            .and_then(|l| l.signing.as_ref())
            .is_some_and(|s| s.id == id && s.reserved.is_some())
    }

    /// In-memory scheduling metadata only: no SQL, key material or permission.
    #[cfg(any(test, feature = "test-support"))]
    pub fn tally_test_signing_stage(&self) -> &'static str {
        let Some(state) = &self.tally else {
            return "disabled";
        };
        if let Some(completion) = &state.completion {
            return completion.trace_kind();
        }
        let Some(running) = state.live.as_ref().and_then(|l| l.signing.as_ref()) else {
            return "idle";
        };
        if running.entered.is_some() {
            return "ready_compute";
        }
        if running.private.is_some() {
            return "ready_enter";
        }
        if running.claimed.is_some() {
            return "ready_claimed";
        }
        if running.reconciled.is_some() {
            return "ready_bind";
        }
        if running.material.is_some() {
            return "ready_material";
        }
        running
            .exchange
            .as_ref()
            .map_or("no_exchange", |e| e.test_read_state().2)
    }

    /// Qualification-only metadata: an original entered component has its
    /// settled Compute-domain observation, before custody/private invocation.
    #[cfg(any(test, feature = "test-support"))]
    pub fn tally_test_compute_material_held(&self) -> bool {
        self.tally
            .as_ref()
            .filter(|s| s.completion.is_none())
            .and_then(|s| s.live.as_ref())
            .and_then(|l| l.signing.as_ref())
            .is_some_and(|s| {
                s.entered.is_some()
                    && s.material
                        .as_ref()
                        .is_some_and(|(stage, _)| matches!(stage, MaterialStage::Compute(_)))
            })
    }

    /// Fixture precondition: a flushed original request has an unconsumed reply.
    #[cfg(any(test, feature = "test-support"))]
    pub fn tally_test_signing_reply_queued(&mut self) -> bool {
        self.tally
            .as_mut()
            .and_then(|s| s.live.as_mut())
            .and_then(|l| l.signing.as_mut())
            .and_then(|r| r.exchange.as_mut())
            .is_some_and(|e| e.test_reply_queued())
    }

    /// The steps the open signing attempt's record holds, oldest first.
    /// In-memory fixture metadata only.
    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_attempt_steps(&self) -> Vec<&'static str> {
        self.tally
            .as_ref()
            .and_then(|s| s.live.as_ref())
            .and_then(|l| l.signing.as_ref())
            .map(|s| s.trace.steps.iter().map(|(step, _)| *step).collect())
            .unwrap_or_default()
    }

    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_expire_signing_read(&mut self) {
        self.tally
            .as_mut()
            .unwrap()
            .live
            .as_mut()
            .unwrap()
            .signing
            .as_mut()
            .unwrap()
            .exchange
            .as_mut()
            .unwrap()
            .test_expire_read();
    }
}

pub(super) fn error(e: tally_signing::Error) -> SpendError {
    #[cfg(any(any(test, feature = "test-support"), debug_assertions))]
    if std::env::var_os("MDK_TALLY_TRACE").is_some() {
        eprintln!("Tally signing cause: {e:?}");
    }
    match e {
        tally_signing::Error::Store(e) => e.into(),
        tally_signing::Error::Chain
        | tally_signing::Error::Authority(crate::table::fixed_signing::Error::Chain) => {
            SpendError::StaleChain
        }
        tally_signing::Error::Window(crate::table::nonce_windows::Error::Store(e)) => e.into(),
        _ => SpendError::Signing,
    }
}
/// Move-only public output retained after a failed/unknown Saved write. Hosts
/// must keep this across explicit owner reopen. It cannot authorize signing.
#[must_use = "retain until reconciliation against the original history succeeds"]
pub struct TallyPublicCompletion {
    saved: Option<tally_signing::PublicSave>,
    proposer: Option<Box<crate::store::orderings::ProposerPublicOutput>>,
    publication: Option<Box<crate::store::orderings::ProposerPublicPublication>>,
    queue: Option<Box<crate::store::orderings::proposer_queue_job::Recovery>>,
    projections: Option<crate::store::TallyIntakeReceipts>,
}
impl TallyPublicCompletion {
    /// Native recovery boundary; may perform journal I/O. Errors leave this
    /// handle available for another explicit recovery attempt. A successful
    /// repeat recognizes the same saved bytes without appending them twice.
    pub fn reconcile(&self, member: &mut Member) -> Result<(), SpendError> {
        if let Some(saved) = &self.saved {
            saved
                .reconcile_component(&mut member.ledger)
                .map_err(error)?;
        }
        if let Some(proposer) = &self.proposer {
            proposer
                .reconcile(&mut member.ledger)
                .map_err(super::approval::error)?;
        }
        if let Some(publication) = &self.publication {
            publication.reconcile(&mut member.ledger)?;
        }
        if let Some(queue) = &self.queue {
            queue.reconcile(&member.ledger)?;
        }
        if let Some(projections) = &self.projections {
            projections.reconcile(&member.ledger)?;
        }
        Ok(())
    }
}

impl Member {
    /// Transfer only failed public completion, never an invoked worker or a
    /// private continuation. The old store must release its lease before reopen.
    pub fn take_tally_public_completion(&mut self) -> Option<TallyPublicCompletion> {
        let mut proposer = None;
        let mut publication = None;
        let mut queue = None;
        let saved = self
            .tally
            .as_mut()
            .and_then(|state| match state.completion.take()? {
                Completion::Held(incomplete) => Some(incomplete.public),
                Completion::HeldProposer { public, .. } => {
                    proposer = Some(public);
                    None
                }
                Completion::HeldPublication(public) => {
                    publication = Some(public);
                    None
                }
                Completion::HeldQueue(public) => {
                    queue = Some(public);
                    None
                }
                pending => {
                    state.completion = Some(pending);
                    None
                }
            });
        let projections = self
            .receive_receipts
            .take()
            .filter(|receipts| !receipts.accounted());
        (saved.is_some()
            || proposer.is_some()
            || publication.is_some()
            || queue.is_some()
            || projections.is_some())
        .then_some(TallyPublicCompletion {
            saved,
            proposer,
            publication,
            queue,
            projections,
        })
    }

    /// Original raw peer-event deadline. No store read or new authority.
    pub fn tally_peer_storage_deadline(&self) -> Option<NativeDeadline> {
        match self.tally.as_ref()?.completion.as_ref()? {
            Completion::Peer(job) => job.deadline(),
            _ => None,
        }
    }
    /// Retain the exact executor record before original-owner worker dispatch.
    pub fn retain_tally_peer_execution(
        &mut self,
        execution: &crate::store::TallyIntakeExecution,
    ) -> Result<(), LedgerError> {
        if self
            .runtime_scope()
            .map_err(|_| LedgerError::ContextMismatch)?
            != execution.operation().scope()
        {
            return Err(LedgerError::ContextMismatch);
        }
        match self.tally.as_mut().and_then(|s| s.completion.as_mut()) {
            Some(Completion::Peer(job)) => job.retain(execution),
            _ => Err(LedgerError::ContextMismatch),
        }
    }
    /// Worker-only preparation/invocation on the same original Ledger.
    pub fn run_tally_peer_storage(
        &mut self,
        execution: crate::store::TallyIntakeExecution,
        admission: &dyn crate::store::TallyStorageAdmission,
    ) {
        if let Some(Completion::Peer(job)) = self.tally.as_mut().and_then(|s| s.completion.as_mut())
        {
            job.run(&mut self.ledger, execution, admission);
        }
    }
    /// Refuse only raw work; an invoked worker exclusively owns this Member.
    pub fn refuse_tally_peer_storage(&mut self, error: LedgerError) {
        if let Some(Completion::Peer(job)) = self.tally.as_mut().and_then(|s| s.completion.as_mut())
        {
            job.refuse(error);
        }
    }

    /// Complete public outputs are recovered before asking for nonce custody,
    /// live owner/relay authority, or nonce-height eligibility.
    pub(in crate::table::member) fn tally_approval(
        &mut self,
        checked: &Checked,
        groups: &[u32],
        now: u64,
    ) -> Result<Option<Act>, SpendError> {
        if !self.poll_tally_storage_completion()? {
            return Ok(None);
        }
        let author = self.identity.my_slot;
        match self.tally_inspect_public_approval(checked, groups)? {
            super::public_approval::Progress::Ready(act) => return Ok(Some(act)),
            super::public_approval::Progress::Pending => return Ok(None),
            super::public_approval::Progress::Incomplete => {}
        }
        let policy = self.ledger.tally_policy_for_manifest(checked.manifest())?;
        if !self
            .ledger
            .tally_private_policy_allowed(policy.id().map_err(|_| SpendError::Signing)?)?
        {
            return Err(SpendError::Signing);
        }
        let id = checked
            .plan(author, groups)
            .and_then(|p| {
                p.id()
                    .map_err(|_| crate::motion::signing_context::Error::Binding)
            })
            .map_err(|_| SpendError::InvalidPayment)?;
        let mut state = self.tally.take().ok_or(SpendError::NotFormed)?;
        let result = self.tally_approval_turn(&mut state, checked, groups, id, now);
        if let Some(signing) = state
            .live
            .as_mut()
            .and_then(|live| live.signing.as_mut())
            .filter(|signing| signing.id == id)
        {
            signing.observe();
            match &result {
                Ok(Some(_)) => signing.trace.end("finished"),
                Err(cause) if !matches!(cause, SpendError::StaleChain) => {
                    signing.trace.fail(format!("{cause:?}"))
                }
                _ => {}
            }
        }
        if result.as_ref().is_ok_and(|a| a.is_some())
            || (result.is_err() && !matches!(result, Err(SpendError::StaleChain)))
        {
            if let Some(live) = &mut state.live {
                if live.signing.as_ref().is_some_and(|s| s.id == id) {
                    live.signing = None;
                }
            }
        }
        self.tally = Some(state);
        result
    }
    fn tally_approval_turn(
        &mut self,
        state: &mut State,
        checked: &Checked,
        groups: &[u32],
        id: [u8; 32],
        now: u64,
    ) -> Result<Option<Act>, SpendError> {
        self.ensure_tally_runtime(state)?;
        let live = state.live.as_mut().ok_or(SpendError::Signing)?;
        if live.signing.as_ref().is_some_and(|s| s.id != id) {
            return Ok(None);
        }
        if live.signing.is_none() {
            if self
                .ledger
                .fixed_act_lookup(id)?
                .is_some_and(|a| a.tally.is_some())
            {
                // A journal is not a saved live permit. Even an unentered but
                // already bound vector cannot restart after its owner ends.
                return Err(SpendError::Signing);
            }
            // Signing takes precedence over speculative refill. A canceled
            // creation remains unactivated and is conservatively retired later.
            live.exchange = None;
            live.creation = None;
            live.allocated = None;
            live.supply_wait = None;
            live.supply_ready = None;
            live.reconciled = false;
            let links = state
                .policy
                .relays
                .iter()
                .map(|url| self.runtime.tally_connect(url))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| SpendError::Signing)?;
            let exchange = live
                .writer
                .begin(
                    Config {
                        policy: &state.policy,
                        stream: &self.stream,
                        owner: self.identity.my_slot,
                        window: Window {
                            table_created: self.identity.table_created,
                            backdate_margin: BACKDATE_MARGIN,
                            now,
                        },
                        mode: Mode::ExistingResources,
                    },
                    &self.ledger,
                    links,
                    &mut self.runtime,
                )
                .map_err(exchange_error)?;
            live.signing = Some(Signing {
                trace: Trace::begin(
                    &state.attempts,
                    checked
                        .manifest()
                        .proposal
                        .txid()
                        .map_err(|_| SpendError::InvalidPayment)?,
                    checked.profile().proposer,
                    state.policy.timeout_ms,
                ),
                id,
                txid: checked
                    .manifest()
                    .proposal
                    .txid()
                    .map_err(|_| SpendError::InvalidPayment)?,
                proposer: checked.profile().proposer,
                exchange: Some(exchange),
                reserved: None,
                claimed: None,
                reconciled: None,
                confirming: None,
                private: None,
                entered: None,
                material: None,
            });
            return Ok(None);
        }
        if live.signing.as_ref().is_some_and(|s| s.private.is_some()) {
            // One storage/compute phase per controller turn. Neither a
            // new worker wait nor a replacement signing permit is introduced.
            if live.signing.as_ref().is_some_and(|s| s.entered.is_some()) {
                self.tally_compute_and_save(state, checked)?;
            } else {
                self.tally_begin_entry(state, checked, None)?;
            }
            return Ok(None);
        }
        let running = live.signing.as_mut().ok_or(SpendError::Signing)?;
        let exchange = running.exchange.as_mut().ok_or(SpendError::Signing)?;
        #[cfg(test)]
        if let Some(lane) = state.next_observation_lane.take() {
            exchange.test_observation_lane(lane);
        }
        let Some(progress) = exchange_progress(
            exchange,
            &mut self.ledger,
            &self.publisher,
            now,
            &mut self.runtime,
            &mut state.completion,
        )
        .map_err(exchange_error)?
        else {
            return Ok(None);
        };
        match progress {
            Progress::Waiting => Ok(None),
            Progress::Recovered => {
                let lane = if running.claimed.is_some() {
                    // Missing current evidence may be a host read in progress.
                    // Check it before moving the exact live candidate. finish
                    // still checks the ORIGINAL view and exchange deadline.
                    let view = state.view.as_ref().ok_or(SpendError::StaleChain)?;
                    let claimed = running.claimed.take().ok_or(SpendError::Signing)?;
                    let (reserved, lane) = claimed
                        .finish(&self.ledger, exchange, view)
                        .map_err(error)?;
                    running.reserved = Some(reserved);
                    lane
                } else if running.reconciled.is_some() {
                    // Preserve both the candidate and its observed domain while
                    // waiting; neither can be reconstructed from the journal.
                    let view = state.view.as_ref().ok_or(SpendError::StaleChain)?;
                    let Some(material) = self.tally_material(
                        &state.policy,
                        &live.owner,
                        id,
                        MaterialStage::Bind,
                        &mut running.material,
                        &mut state.completion,
                    )?
                    else {
                        return Ok(None);
                    };
                    let (reconciled, marker) =
                        running.reconciled.take().ok_or(SpendError::Signing)?;
                    let flight =
                        self.with_tally_material(&state.policy, material, |ledger, signer| {
                            reconciled.bind(ledger, exchange, checked, groups, view, signer.domain)
                        })?;
                    state.completion = Some(Completion::Binding {
                        id,
                        flight: Box::new(flight),
                        marker,
                    });
                    return Ok(None);
                } else {
                    // No retained candidate may borrow a replacement observation.
                    // A lost continuation after Bound is permanently unusable.
                    if self
                        .ledger
                        .fixed_act_lookup(id)?
                        .is_some_and(|act| act.tally.is_some())
                    {
                        return Err(SpendError::Signing);
                    }
                    // Keep the exact domain observation while the host acquires
                    // a fresh chain sample for this not-yet-prepared vector.
                    if running.material.is_some() && state.view.is_none() {
                        return Ok(None);
                    }
                    let Some(material) = self.tally_material(
                        &state.policy,
                        &live.owner,
                        id,
                        MaterialStage::Prepare,
                        &mut running.material,
                        &mut state.completion,
                    )?
                    else {
                        if state.completion.is_some() {
                            // The domain-read wait ends this host turn. Refresh
                            // before capturing the candidate, not after its
                            // reconciliation/binding/claims have started.
                            state.view = None;
                        }
                        return Ok(None);
                    };
                    // Pool exhaustion has not consumed the checkpoint or vector.
                    #[cfg(test)]
                    let reserved_lane = state.next_vector_lane.take();
                    #[cfg(not(test))]
                    let reserved_lane = None;
                    let Some(lane) = checkpoint_lane(reserved_lane)? else {
                        return Ok(None);
                    };

                    let view = state.view.as_ref().ok_or(SpendError::StaleChain)?;
                    // Fold the authenticated current owner state before inspecting
                    // this vector. Inherited bits remain unattributed burns.
                    let marker = nonce_marker::installed().ok_or(SpendError::Signing)?;
                    match live
                        .owner
                        .prepare_reconciliation(
                            &mut self.ledger,
                            marker.as_ref(),
                            &state.policy,
                            self.identity.my_slot,
                        )
                        .map_err(supply_error)?
                    {
                        Step::Ready(false) => {}
                        Step::Ready(true) => return Ok(None),
                        Step::Maintenance(work) => {
                            start_maintenance(work, &mut self.ledger, &marker, state, Some(lane))?;
                            return Ok(None);
                        }
                    }
                    let flight =
                        self.with_tally_material(&state.policy, material, |ledger, signer| {
                            tally_signing::prepare_vector(
                                ledger,
                                exchange,
                                tally_signing::Request {
                                    checked,
                                    groups,
                                    evidence: checked.manifest_bytes(),
                                    view,
                                },
                                signer,
                                lane,
                            )
                        })?;
                    state.completion = Some(Completion::Preparation {
                        id,
                        flight: Box::new(flight),
                        marker,
                    });
                    return Ok(None);
                };
                let checkpoint = running
                    .reserved
                    .as_ref()
                    .ok_or(SpendError::Signing)?
                    .checkpoint(
                        &self.ledger,
                        &live.owner,
                        u32::try_from(now).map_err(|_| SpendError::Signing)?,
                    )
                    .map_err(error)?;
                let minted = envelope::build_original(
                    &self.stream,
                    &state.policy,
                    self.identity.my_slot,
                    &self.seal,
                    &self.publisher,
                    &checkpoint,
                    &mut self.runtime,
                )
                .map_err(|_| SpendError::Signing)?;
                let original = envelope::open_original(
                    &minted.event,
                    &self.stream,
                    &state.policy,
                    self.identity.my_slot,
                    self.publisher.public(),
                    Window {
                        table_created: self.identity.table_created,
                        backdate_margin: BACKDATE_MARGIN,
                        now,
                    },
                )
                .map_err(|_| SpendError::Signing)?;
                let write = exchange
                    .start_publish(&mut self.ledger, original)
                    .map_err(exchange_error)?;
                state.completion = Some(Completion::Checkpoint(write.dispatch(lane)));
                Ok(None)
            }
            Progress::Confirmed => {
                if exchange.needs_confirmation_write() {
                    #[cfg(test)]
                    let reserved_lane = state.next_confirmation_lane.take();
                    #[cfg(not(test))]
                    let reserved_lane = None;
                    let Some(lane) = checkpoint_lane(reserved_lane)? else {
                        return Ok(None);
                    };
                    let write = exchange
                        .start_confirmation(&mut self.ledger)
                        .map_err(exchange_error)?;
                    state.completion = Some(Completion::Checkpoint(write.dispatch(lane)));
                    return Ok(None);
                }
                // Reserve the write worker before consuming either original
                // proof or vector. Pool pressure leaves this same attempt live.
                #[cfg(test)]
                let reserved_lane = state
                    .next_private_confirmation_lane
                    .take()
                    .map(|lane| *lane);
                #[cfg(not(test))]
                let reserved_lane = None;
                let Some(lane) = checkpoint_lane(reserved_lane)? else {
                    return Ok(None);
                };
                let proof = running
                    .exchange
                    .take()
                    .ok_or(SpendError::Signing)?
                    .finish_recorded(&self.ledger)
                    .map_err(exchange_error)?;
                let (confirming, flight) = running
                    .reserved
                    .take()
                    .ok_or(SpendError::Signing)?
                    .prepare_confirmation(&mut self.ledger, proof, lane)
                    .map_err(error)?;
                running.confirming = Some(Box::new(confirming));
                state.completion = Some(Completion::PrivateConfirmation {
                    id,
                    flight: Box::new(flight),
                });
                Ok(None)
            }
        }
    }
    /// Give the ordinary relay driver one opportunity to load a newly committed
    /// proposer envelope. Its normal outbox checks and retry deadlines still apply.
    pub fn take_tally_proposer_outbox_turn(&mut self) -> bool {
        self.tally
            .as_mut()
            .is_some_and(|state| std::mem::take(&mut state.proposer_outbox_due))
    }

    /// A retained payment operation needs ordinary service before public handoff
    /// polling. This includes waiting signing exchanges and expired continuations
    /// whose refusal still needs processing. Completed payments can remain in the
    /// durable work index without owning such an operation. Metadata only: no
    /// storage I/O, new operation, authority or extension of a deadline.
    pub fn tally_payment_continuation_pending(&self) -> bool {
        self.tally.as_ref().is_some_and(|state| {
            state
                .approval
                .as_ref()
                .is_some_and(|approval| approval.preparation_pending())
                || state.proposer.is_some()
                || state.proposer_to_publish.is_some()
                || state
                    .own_use
                    .as_ref()
                    .is_some_and(|ready| ready.inbox_pending())
                || state
                    .live
                    .as_ref()
                    .is_some_and(|live| live.signing.is_some())
        })
    }

    /// Metadata only. Unlike advisory-read priority, this requires current chain
    /// evidence as well as an unexpired original local continuation. A host must
    /// still recheck under the original Member lock before attempting work.
    pub fn tally_signing_continuation_ready(&self) -> bool {
        self.tally_signing_continuation().is_some()
    }

    /// Metadata for bounding a host turn to one already-confirmed component.
    /// Absent while a receipt is pending or the original owner/proof/chain is
    /// not ready. This is not a capability: every phase must still use the
    /// ordinary continuation, with all current storage and private gates.
    pub fn tally_signing_component(&self) -> Option<([u8; 32], u8)> {
        let (_, _, id) = self.tally_signing_continuation()?;
        let private = self
            .tally
            .as_ref()?
            .live
            .as_ref()?
            .signing
            .as_ref()?
            .private
            .as_ref()?;
        private
            .local_continuation_ready()
            .then_some((id, private.ordinal()))
    }

    pub(in crate::table::member) fn tally_signing_continuation(
        &self,
    ) -> Option<(bitcoin::Txid, u8, [u8; 32])> {
        if !self.tally_local_continuation_ready() {
            return None;
        }
        let state = self.tally.as_ref()?;
        state.view.as_ref()?.tip().ok()?;
        let live = state.live.as_ref()?;
        if !live.owner.authority().is_current() {
            return None;
        }
        let running = live.signing.as_ref()?;
        self.ledger.musig2_chain_fresh(&running.txid).then_some((
            running.txid,
            running.proposer,
            running.id,
        ))
    }

    /// Advisory scheduling only: an original local continuation needs its next turn.
    /// This reads only local clock/source metadata and grants no permission.
    /// Expiry releases advisory reads even while the current chain is absent.
    /// Drivers must still poll
    /// storage and progress the original work, including refusal/closure. A
    /// missing current chain view must be acquired normally, never renewed here.
    pub fn tally_local_continuation_ready(&self) -> bool {
        self.tally
            .as_ref()
            .filter(|state| state.completion.is_none())
            .and_then(|state| state.live.as_ref())
            .and_then(|live| live.signing.as_ref())
            .is_some_and(|running| {
                running
                    .reconciled
                    .as_ref()
                    .is_some_and(|(vector, _)| vector.original_observation_live())
                    || running
                        .claimed
                        .as_ref()
                        .is_some_and(|vector| vector.original_observation_live())
                    || running
                        .private
                        .as_ref()
                        .is_some_and(|private| private.local_continuation_ready())
            })
    }

    /// Scheduling hint only. Consume retained local observations before a new
    /// inbox turn can change their revision or age their original chain sample.
    /// The original vector, owner, confirmation and private gates still apply.
    pub(in crate::table::member) fn tally_private_target(
        &mut self,
    ) -> Result<Option<(bitcoin::Txid, u8)>, SpendError> {
        let preparing = self
            .tally
            .as_ref()
            .and_then(|s| s.approval.as_ref())
            .and_then(|a| a.target());
        let target = self
            .tally
            .as_ref()
            .and_then(|s| s.live.as_ref())
            .and_then(|live| live.signing.as_ref())
            .filter(|s| {
                s.private.is_some()
                    || s.material.is_some()
                    || s.reconciled.is_some()
                    || s.claimed.is_some()
            })
            .map(|s| (s.txid, s.proposer))
            .or(preparing);
        if let Some((txid, _)) = target {
            if self.ledger.fixed_work_closed(&txid)?
                || !self
                    .ledger
                    .proposal_lifecycle(&txid)?
                    .is_some_and(|s| s.permits_dispatch() && !s.chain_suppressed)
            {
                // Paused/stopped work cannot monopolize future turns. Dropping
                // its private continuation never reverses Entering or its binding.
                if let Some(state) = self.tally.as_mut() {
                    state.approval = None;
                }
                if let Some(live) = self.tally.as_mut().and_then(|s| s.live.as_mut()) {
                    if let Some(signing) = &mut live.signing {
                        signing.ending("payment_closed");
                    }
                    live.signing = None;
                }
                return Ok(None);
            }
        }
        Ok(target)
    }

    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_panic_adoption(&self) {
        PANIC_ADOPTION.set(true);
    }

    /// Non-consuming metadata-only poll. `None` means no completion duty;
    /// `Some(false)` means the original journal/peer worker has not returned.
    /// `Some(true)` permits dispatch of adoption on the original Member only.
    /// Readiness grants no new live authority and performs no storage I/O.
    pub fn tally_storage_completion_ready(&mut self) -> Option<bool> {
        use Completion::*;
        Some(match self.tally.as_mut()?.completion.as_mut()? {
            SupplyRead(work) => work.ready(),
            SupplyDomain { flight, .. } => flight.ready(),
            DomainRead { flight, .. } => flight.ready(),
            Approval(job) => job.ready(),
            Proposer(job) => job.ready(),
            ProposerOutput(_, job) => job.ready(),
            ProposerPublication(_, job) => job.ready(),
            ProposerQueue(job) => job.poll().is_ready(),
            RepairConsent(job) => job.ready(),
            RepairInbox(job) => job.ready(),
            Preparation { flight, .. } => flight.ready(),
            Binding { flight, .. } => flight.ready(),
            Reservation { flight, .. } => flight.ready(),
            PrivateConfirmation { flight, .. } => flight.ready(),
            PublicApproval(flight) => flight.ready(),
            OwnUse(work) => work.ready(),
            Enter { flight, .. } => flight.ready(),
            Save { flight, .. } => flight.ready(),
            Held(_) | HeldProposer { .. } | HeldPublication(_) | HeldQueue(_) | Failed => true,
            Checkpoint(flight) => flight.ready(),
            Observation(flight) => flight.ready(),
            Peer(job) => job.poll().is_ready(),
            Notice(flight) => flight.ready(),
            Maintenance { flight, .. } => flight.ready(),
            Generation { flight, .. } => flight.ready(),
            Allocation { flight, .. } => flight.ready(),
            Activation { flight, .. } => flight.ready(),
        })
    }

    /// Poll an invoked storage completion before acquiring chain or live
    /// authority. `false` means an owed receipt or next storage stage remains.
    /// A reservation rechecks its original live gates before a fresh marker
    /// consume. This cannot perform a scalar operation or restore live authority.
    pub fn poll_tally_storage_completion(&mut self) -> Result<bool, SpendError> {
        if self.receive_job.is_some() {
            return Ok(false);
        }
        let Some(mut state) = self.tally.take() else {
            return Ok(true);
        };
        // A completed append can schedule the next retained storage stage.
        // Keep the controller parked instead of running inbox/SQL work between
        // binding and its revision-pinned claims.
        let result = self
            .tally_drain_completion(&mut state)
            .map(|done| done && !state.completion_pending());
        self.tally = Some(state);
        result
    }

    fn tally_drain_completion(&mut self, state: &mut State) -> Result<bool, SpendError> {
        let Some(mut completion) = state.completion.take() else {
            return Ok(true);
        };
        #[cfg(debug_assertions)]
        let stage = completion.trace_kind();
        #[cfg(debug_assertions)]
        let trace_started = std::env::var_os("MDK_TALLY_TRACE")
            .is_some()
            .then(crate::clock::Instant::now);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.tally_apply_completion(state, &mut completion)
        }));
        #[cfg(debug_assertions)]
        if let Some(started) = trace_started {
            let outcome = match &result {
                Ok(Ok(true)) => "ready",
                Ok(Ok(false)) => "pending",
                Ok(Err(_)) => "refused",
                Err(_) => "panicked",
            };
            // Closed stage names and local durations only; no remote data or
            // signing material. A completed receipt is not live permission.
            eprintln!(
                "Tally completion timing: stage={stage} work_us={} outcome={outcome}",
                started.elapsed().as_micros()
            );
        }
        match result {
            Ok(result) => {
                #[cfg(debug_assertions)]
                if let Err(cause) = result {
                    if std::env::var_os("MDK_TALLY_TRACE").is_some() {
                        let reason = match cause {
                            SpendError::Store(LedgerError::StaleProposal) => "stale_proposal",
                            SpendError::Store(LedgerError::ReopenRequired) => "reopen_required",
                            SpendError::StaleChain => "stale_chain",
                            _ => "other",
                        };
                        eprintln!("Tally completion refused: stage={stage} reason={reason}");
                    }
                }
                if matches!(result, Ok(false))
                    || matches!(
                        completion,
                        Completion::Held(_)
                            | Completion::HeldProposer { .. }
                            | Completion::HeldPublication(_)
                            | Completion::HeldQueue(_)
                            | Completion::Failed
                    )
                {
                    state.completion = Some(completion);
                }
                result
            }
            Err(_) => {
                self.ledger.require_reopen();
                if let Completion::Peer(job) = &completion {
                    self.receive_receipts = job.receipts().filter(|receipts| !receipts.accounted());
                }
                state.disconnect();
                // A pending Save owns public bytes independently of the live
                // signer. SaveWritten also protects bytes while adopting I/O.
                if state.completion.is_none() {
                    state.completion = Some(match completion {
                        Completion::Save { mut flight, .. } => flight
                            .take_incomplete()
                            .map_or(Completion::Failed, Completion::Held),
                        Completion::Held(held) => Completion::Held(held),
                        Completion::ProposerOutput(_, mut job) => {
                            job.take_public().map_or(Completion::Failed, |public| {
                                Completion::HeldProposer {
                                    public: Box::new(public),
                                    cause: crate::table::fixed_signing::Error::Store(
                                        LedgerError::ReopenRequired,
                                    ),
                                }
                            })
                        }
                        held @ Completion::HeldProposer { .. } => held,
                        Completion::ProposerPublication(_, mut job) => {
                            job.take_public().map_or(Completion::Failed, |public| {
                                Completion::HeldPublication(Box::new(public))
                            })
                        }
                        held @ Completion::HeldPublication(_) => held,
                        Completion::ProposerQueue(mut job) => job
                            .take_recovery()
                            .map_or(Completion::Failed, |r| Completion::HeldQueue(Box::new(r))),
                        held @ Completion::HeldQueue(_) => held,
                        _ => Completion::Failed,
                    });
                }
                Err(LedgerError::ReopenRequired.into())
            }
        }
    }

    fn tally_apply_completion(
        &mut self,
        state: &mut State,
        completion: &mut Completion,
    ) -> Result<bool, SpendError> {
        use std::task::Poll;
        #[cfg(test)]
        if PANIC_ADOPTION.replace(false) {
            panic!("lost Member adoption before receipt consumption");
        }
        match completion {
            Completion::SupplyRead(work) => match work.poll(&self.ledger, state.live.as_ref()) {
                Poll::Pending => return Ok(false),
                Poll::Ready(Ok(Some(ready))) => {
                    if let Some(live) = &mut state.live {
                        live.supply_ready = Some(Box::new(ready));
                    }
                }
                Poll::Ready(Ok(None)) => {}
                Poll::Ready(Err(cause)) => {
                    state.disconnect();
                    return Err(cause.into());
                }
            },
            Completion::DomainRead {
                id,
                runtime,
                stage,
                flight,
            } => {
                if !flight.ready() {
                    return Ok(false);
                }
                // Retirement drains worker ownership but ignores observations.
                // There is no write to adopt, no reopen duty, and no live owner
                // or signer may be reconstructed from the returned bytes.
                let Some(live) = state.live.as_mut().filter(|live| {
                    live.owner.runtime() == *runtime && live.owner.authority().is_current()
                }) else {
                    return Ok(true);
                };
                let Some(signing) = live.signing.as_mut().filter(|signing| signing.id == *id)
                else {
                    return Ok(true);
                };
                match flight.poll(&self.ledger) {
                    Poll::Pending => return Ok(false),
                    Poll::Ready(Ok(material)) => {
                        signing.material = Some((*stage, Box::new(material)))
                    }
                    Poll::Ready(Err(cause)) => {
                        if let Some(signing) = &mut live.signing {
                            signing.ending("key_material_read_failed");
                        }
                        live.signing = None;
                        return Err(cause.into());
                    }
                }
            }
            Completion::RepairConsent(job) => match job.poll(&mut self.ledger) {
                Poll::Pending => return Ok(false),
                Poll::Ready(Err(cause)) => {
                    state.approval = None;
                    return Err(super::approval::error(cause));
                }
                Poll::Ready(Ok(Some(ready))) => {
                    if let Some(approval) = &mut state.approval {
                        approval.ready = Some(ready);
                    }
                }
                Poll::Ready(Ok(None)) => state.approval = None,
            },
            Completion::RepairInbox(job) => {
                match job.poll(&mut self.ledger) {
                    Poll::Pending => return Ok(false),
                    Poll::Ready(Err(cause)) => {
                        state.disconnect();
                        return Err(cause.into());
                    }
                    Poll::Ready(Ok(object)) => {
                        state.approval_recovery_resume = Some(Box::new(object))
                    }
                }
                // The later inbox turn reauthenticates; adoption never counts,
                // publishes, or reconstructs private permission.
            }
            Completion::ProposerQueue(job) => match job.poll() {
                Poll::Pending => return Ok(false),
                Poll::Ready(Ok(())) => {
                    state.proposer_outbox_due = true;
                    state.proposer_to_publish = job.following_fragment_payment();
                }
                Poll::Ready(Err(error)) => {
                    if let Some(recovery) = job.take_recovery() {
                        self.ledger.require_reopen();
                        state.completion = Some(Completion::HeldQueue(Box::new(recovery)));
                        state.disconnect();
                        return Err(LedgerError::ReopenRequired.into());
                    }
                    state.disconnect();
                    return Err(error.into());
                }
            },
            Completion::HeldQueue(_) => return Err(LedgerError::ReopenRequired.into()),
            Completion::ProposerPublication(txid, job) => match job.poll(&mut self.ledger) {
                Poll::Pending => return Ok(false),
                Poll::Ready(Ok(())) => {
                    state.public_proposer_owner = None;
                    state.proposer_to_publish = Some(*txid);
                }
                Poll::Ready(Err(_)) => {
                    state.completion =
                        Some(job.take_public().map_or(Completion::Failed, |public| {
                            Completion::HeldPublication(Box::new(public))
                        }));
                    state.disconnect();
                    return Err(LedgerError::ReopenRequired.into());
                }
            },
            Completion::HeldPublication(_) => return Err(LedgerError::ReopenRequired.into()),
            Completion::ProposerOutput(txid, job) => {
                match job.poll(&mut self.ledger) {
                    Poll::Pending => return Ok(false),
                    Poll::Ready(Ok(())) => state.proposer_to_publish = Some(*txid),
                    Poll::Ready(Err(cause)) => {
                        state.completion =
                            Some(job.take_public().map_or(Completion::Failed, |public| {
                                Completion::HeldProposer {
                                    public: Box::new(public),
                                    cause,
                                }
                            }));
                        state.disconnect();
                        return Err(LedgerError::ReopenRequired.into());
                    }
                }
                // Public persistence does not publish or enter another signer.
            }
            Completion::HeldProposer { cause, .. } => {
                let _original_failure = cause;
                return Err(LedgerError::ReopenRequired.into());
            }
            Completion::Proposer(job) => {
                let txid = job.txid();
                let outcome = match job.poll(&mut self.ledger) {
                    Poll::Pending => return Ok(false),
                    Poll::Ready(outcome) => outcome,
                };
                // Every terminal outcome releases its live continuation,
                // including projection/adoption errors below.
                let proposer = state.proposer.take();
                match outcome {
                    Err(cause) => return self.fixed_proposer_outcome(&txid, Err(cause)),
                    Ok(Some(crate::store::orderings::ProposerOutcome::Prepared(proposal))) => {
                        if proposal.txid != txid.to_byte_array() {
                            return Err(SpendError::Signing);
                        }
                        // Selection is finished for this exact proposal. Do not
                        // keep refreshing advisory peers through publication and
                        // its finite history check, waiting for a later UI call.
                        // The single completion slot holds this proposer write,
                        // so no invoked peer-storage job can be discarded here.
                        if state.peer_intent == Some(txid) {
                            state.want_peers = false;
                            state.peers.clear();
                            state.peer_pending = None;
                            state.peer_next = None;
                        }
                        if proposer.as_ref().is_some_and(|p| p.review.is_none()) {
                            self.ledger.fixed_planning_checked(&txid)?;
                        }
                    }
                    Ok(Some(crate::store::orderings::ProposerOutcome::ApprovedOnly(cause))) => {
                        // The typed outcome proves original consent is durable.
                        // Preserve its host-wait projection without turning a
                        // successful approval into an alleged uncommitted one.
                        match self.fixed_proposer_outcome::<()>(&txid, Err(cause)) {
                            Err(SpendError::Signing) => {}
                            Err(other) => return Err(other),
                            Ok(()) => return Err(SpendError::Signing),
                        }
                    }
                    Ok(None) => {}
                }
                // A later admitted turn loads the public plan and rechecks all
                // private gates. Receipt adoption never begins signing.
            }
            Completion::Approval(job) => match job.poll(&mut self.ledger) {
                Poll::Pending => return Ok(false),
                Poll::Ready(Err(cause)) => {
                    state.approval = None;
                    return Err(super::approval::error(cause));
                }
                Poll::Ready(Ok(Some(ready))) => {
                    if let Some(approval) = &mut state.approval {
                        approval.ready = Some(ready);
                    }
                }
                Poll::Ready(Ok(None)) => state.approval = None,
            },
            Completion::Preparation { id, flight, marker } => {
                let signing = state
                    .live
                    .as_mut()
                    .filter(|live| live.owner.authority().is_current())
                    .and_then(|live| live.signing.as_mut())
                    .filter(|signing| signing.id == *id);
                let exchange = signing
                    .as_ref()
                    .and_then(|signing| signing.exchange.as_ref());
                match flight.poll(&mut self.ledger, marker.as_ref(), exchange) {
                    Poll::Pending => return Ok(false),
                    Poll::Ready(Err(cause)) => {
                        state.disconnect();
                        return Err(error(cause));
                    }
                    Poll::Ready(Ok(reconciled)) => {
                        if let Some(signing) = signing {
                            signing.reconciled =
                                reconciled.map(|vector| (Box::new(vector), marker.clone()));
                        }
                    }
                }
                // Queue only the next ciphertext observation on the original
                // owner. Re-entering the whole payment just to start this read
                // needlessly ages the candidate's short chain observation.
                // Binding still needs a later live turn and all original gates.
                if let Some(live) = state
                    .live
                    .as_mut()
                    .filter(|live| live.owner.authority().is_current())
                {
                    if let Some(running) = live.signing.as_mut().filter(|running| {
                        running.id == *id
                            && running.material.is_none()
                            && running
                                .reconciled
                                .as_ref()
                                .is_some_and(|(vector, _)| vector.original_observation_live())
                    }) {
                        if !self.ledger.fixed_work_closed(&running.txid)?
                            && self
                                .ledger
                                .proposal_lifecycle(&running.txid)?
                                .is_some_and(|s| s.permits_dispatch() && !s.chain_suppressed)
                        {
                            if let Some(material) = self.tally_material(
                                &state.policy,
                                &live.owner,
                                running.id,
                                MaterialStage::Bind,
                                &mut running.material,
                                &mut state.completion,
                            )? {
                                running.material = Some((MaterialStage::Bind, Box::new(material)));
                            }
                        }
                    }
                }
            }
            Completion::Binding { id, flight, marker } => {
                let signing = state
                    .live
                    .as_ref()
                    .filter(|live| live.owner.authority().is_current())
                    .and_then(|live| live.signing.as_ref())
                    .filter(|signing| signing.id == *id);
                let exchange = signing.and_then(|signing| signing.exchange.as_ref());
                match flight.poll(&mut self.ledger, exchange, state.view.as_ref()) {
                    Poll::Pending => return Ok(false),
                    Poll::Ready(Err(cause)) => {
                        state.disconnect();
                        return Err(error(cause));
                    }
                    Poll::Ready(Ok(Some(flight))) => {
                        state.completion = Some(Completion::Reservation {
                            id: *id,
                            flight: Box::new(flight),
                            marker: marker.clone(),
                        });
                    }
                    Poll::Ready(Ok(None)) => {}
                }
            }
            Completion::Reservation { id, flight, marker } => {
                let signing = state
                    .live
                    .as_mut()
                    .filter(|live| live.owner.authority().is_current())
                    .and_then(|live| live.signing.as_mut())
                    .filter(|signing| signing.id == *id);
                let exchange = signing
                    .as_ref()
                    .and_then(|signing| signing.exchange.as_ref());
                match flight.poll(
                    &mut self.ledger,
                    marker.as_ref(),
                    exchange,
                    state.view.as_ref(),
                ) {
                    Poll::Pending => return Ok(false),
                    Poll::Ready(Err(cause)) => {
                        state.disconnect();
                        return Err(error(cause));
                    }
                    Poll::Ready(Ok(claimed)) => {
                        if let Some(signing) = signing {
                            signing.claimed = claimed.map(Box::new);
                        }
                    }
                }
            }
            Completion::OwnUse(work) => {
                match work.poll(&mut self.ledger) {
                    Poll::Pending => return Ok(false),
                    Poll::Ready(Ok(ready)) => state.own_use = Some(Box::new(ready)),
                    Poll::Ready(Err(cause)) => {
                        state.disconnect();
                        return Err(cause);
                    }
                }
                // No acceptance, counting, private continuation or publication.
                // The inbox consumer reauthenticates the exact object next turn.
            }
            Completion::PublicApproval(flight) => {
                match flight.poll(&mut self.ledger) {
                    Poll::Pending => return Ok(false),
                    Poll::Ready(Err(cause)) => {
                        state.disconnect();
                        return Err(cause.into());
                    }
                    Poll::Ready(Ok(act)) => {
                        if let Some(mut check) = state.public_approval.take() {
                            check.saved(act).map_err(error)?;
                            state.public_approval = Some(check);
                        }
                    }
                }
                // A stored public approval grants no private permission and
                // publishes nothing. A later turn rechecks its original plan.
            }
            Completion::PrivateConfirmation { id, flight } => {
                let record = match flight.poll(&mut self.ledger) {
                    Poll::Pending => return Ok(false),
                    Poll::Ready(Err(cause)) => {
                        state.disconnect();
                        return Err(error(cause));
                    }
                    Poll::Ready(Ok(record)) => record,
                };
                if let Some(signing) = state
                    .live
                    .as_mut()
                    .filter(|live| live.owner.authority().is_current())
                    .and_then(|live| live.signing.as_mut())
                    .filter(|signing| signing.id == *id)
                {
                    let result = signing
                        .confirming
                        .take()
                        .ok_or(SpendError::Signing)
                        .and_then(|confirming| {
                            confirming.complete(&self.ledger, record).map_err(error)
                        });
                    match result {
                        Ok(private) => signing.private = Some(private),
                        Err(cause) => {
                            state.disconnect();
                            return Err(cause);
                        }
                    }
                }
                // Without the original signer this is only a durable fact.
            }
            Completion::Notice(flight) => {
                match flight.poll(&mut self.ledger) {
                    Poll::Pending => {
                        return Ok(false);
                    }
                    Poll::Ready(Err(error)) => {
                        state.disconnect();
                        return Err(error.into());
                    }
                    Poll::Ready(Ok(())) => {}
                }
                // Completion only closes the public proof-delivery obligation.
            }
            Completion::Maintenance { flight, marker } => {
                match flight.poll(&mut self.ledger, Some(marker.as_ref())) {
                    Poll::Pending => {
                        return Ok(false);
                    }
                    Poll::Ready(Err(error)) => {
                        state.disconnect();
                        return Err(super::supply_error(error));
                    }
                    Poll::Ready(Ok(())) => {}
                }
                // Negative-state completion changes no Live continuation. The
                // next admitted turn rereads supply and its original exchange.
                let supply = self.ledger.tally_supply()?;
                state
                    .announced
                    .retain(|id| supply.windows.get(id).is_some_and(|w| !w.retired));
            }
            Completion::SupplyDomain { flight, queued } => {
                match flight.poll(&mut self.ledger) {
                    Poll::Pending => {
                        return Ok(false);
                    }
                    Poll::Ready(Err(error)) => {
                        state.disconnect();
                        return Err(error.into());
                    }
                    Poll::Ready(Ok(())) => {}
                }
                if let (Some(intent), Some(live)) = (queued.take(), &mut state.live) {
                    if intent.matches(live) {
                        live.supply_wait = Some(intent);
                    }
                }
                // Preserve only the original intent, never a renewed chain view
                // or Creation token. Its next read requires a later live turn.
            }
            Completion::Allocation {
                attempt,
                flight,
                marker,
            } => {
                let allocated = match flight.poll(&mut self.ledger, marker.as_ref()) {
                    Poll::Pending => return Ok(false),
                    Poll::Ready(Err(error)) => {
                        state.disconnect();
                        return Err(super::supply_error(error));
                    }
                    Poll::Ready(Ok(allocated)) => allocated,
                };
                if let Some(live) = state.live.as_mut().filter(|live| {
                    live.allocated.is_none()
                        && live.creation.is_none()
                        && live
                            .exchange
                            .as_ref()
                            .is_some_and(|exchange| exchange.attempt() == *attempt)
                        && live.owner.accepts_allocation(&self.ledger, &allocated)
                }) {
                    live.allocated = Some(Box::new((*attempt, allocated)));
                }
                // This is an allocation fact only. Offer derivation is admitted
                // in a later live turn and must pass its original view again.
            }
            Completion::Generation { attempt, flight } => {
                let creation = match flight.poll(&mut self.ledger) {
                    Poll::Pending => {
                        return Ok(false);
                    }
                    Poll::Ready(Ok(creation)) => creation,
                    Poll::Ready(Err(error)) => {
                        state.disconnect();
                        return Err(super::supply_error(error));
                    }
                };
                if let Some(creation) = creation {
                    if let Some(live) = state.live.as_mut().filter(|live| {
                        live.creation.is_none()
                            && live
                                .exchange
                                .as_ref()
                                .is_some_and(|exchange| exchange.attempt() == *attempt)
                            && live.owner.accepts_creation(&self.ledger, &creation)
                    }) {
                        #[cfg(any(any(test, feature = "test-support"), debug_assertions))]
                        if std::env::var_os("MDK_TALLY_TRACE").is_some() {
                            // A prepared public header may reach the cumulative checkpoint
                            // before its individual offer is published. Activation is observed separately.
                            let header = &creation.offer().header;
                            if let Ok(id) = header.id() {
                                eprintln!(
                                    "Tally prepared header={} height={} block={} expires={}",
                                    crate::socket::event::lower_hex(&id),
                                    header.created_height,
                                    bitcoin::BlockHash::from_byte_array(header.created_block),
                                    header.expires_height
                                );
                            }
                        }
                        live.creation = Some(creation);
                    }
                }
            }
            Completion::Activation {
                runtime,
                header,
                checkpoint,
                flight,
            } => {
                let mut written = match flight.poll(&self.ledger) {
                    Poll::Pending => {
                        return Ok(false);
                    }
                    Poll::Ready(Ok(written)) => written,
                    Poll::Ready(Err(error)) => {
                        state.disconnect();
                        return Err(error.into());
                    }
                };
                let record = match written.complete(&mut self.ledger) {
                    Ok(record) => record,
                    Err(error) => {
                        state.disconnect();
                        return Err(error.into());
                    }
                };
                let expected = crate::store::tally_supply::Record::Activated {
                    header: *header,
                    checkpoint: *checkpoint,
                };
                if record != expected {
                    state.disconnect();
                    return Err(LedgerError::ContextMismatch.into());
                }
                if let Some(live) = state.live.as_mut().filter(|live| {
                    live.owner.runtime() == *runtime && live.owner.authority().is_current()
                }) {
                    live.reconciled = true;
                }
            }
            Completion::Peer(job) => match job.poll() {
                Poll::Pending => {
                    return Ok(false);
                }
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => {
                    self.receive_receipts = job.receipts().filter(|receipts| !receipts.accounted());
                    state.disconnect();
                    return Err(error.into());
                }
            },
            Completion::Observation(flight) => match flight.poll(&mut self.ledger) {
                Poll::Pending => {
                    return Ok(false);
                }
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => {
                    state.disconnect();
                    return Err(error.into());
                }
            },
            Completion::Checkpoint(flight) => {
                match flight.poll_complete(&mut self.ledger) {
                    Poll::Pending => return Ok(false),
                    Poll::Ready(result) => {
                        result?;
                    }
                }
                // A later exchange still needs all original live gates.
            }
            Completion::Enter { id, flight } => {
                let (written, lane) = match flight.poll() {
                    Poll::Pending => {
                        return Ok(false);
                    }
                    Poll::Ready(result) => result.map_err(error)?,
                };
                let signing = state
                    .live
                    .as_mut()
                    .filter(|live| live.owner.authority().is_current())
                    .and_then(|live| live.signing.as_mut())
                    .filter(|signing| signing.id == *id);
                if let Some(signing) = signing {
                    let private = signing.private.as_mut().ok_or(SpendError::Signing)?;
                    signing.entered = Some((
                        private
                            .complete_enter(&mut self.ledger, written)
                            .map_err(error)?,
                        lane,
                    ));
                } else {
                    // Durable entry remains burned after owner loss. Completing
                    // it does not recreate the absent private continuation.
                    let _entered = written.complete(&mut self.ledger).map_err(error)?;
                }
                if let Some(view) = &state.view {
                    view.trace_supply("private-enter-complete");
                }
                self.tally_prefetch_private_material(state, *id)?;
            }
            Completion::Save { id, flight } => {
                let (written, _lane) = match flight.poll() {
                    Poll::Pending => {
                        return Ok(false);
                    }
                    Poll::Ready(result) => result.map_err(error)?,
                };
                let saved = match written.complete(&mut self.ledger) {
                    Ok(saved) => saved,
                    Err(incomplete) => {
                        let failure = error(incomplete.error);
                        state.completion = Some(Completion::Held(incomplete));
                        state.disconnect();
                        return Err(failure);
                    }
                };
                if let Some(live) = state
                    .live
                    .as_mut()
                    .filter(|live| live.owner.authority().is_current())
                {
                    if let Some(signing) = live.signing.as_mut().filter(|s| s.id == *id) {
                        let private = signing.private.as_mut().ok_or(SpendError::Signing)?;
                        if private
                            .accept_saved_component(&mut self.ledger, saved)
                            .map_err(error)?
                        {
                            // The full vector is durable. Release the active
                            // slot now: a later public recovery turn needs no
                            // signer and must not hold supply maintenance busy.
                            if let Some(signing) = &mut live.signing {
                                signing.ending("finished");
                            }
                            live.signing = None;
                        }
                    }
                }
                self.tally_prefetch_private_material(state, *id)?;
            }
            Completion::Failed => return Err(LedgerError::ReopenRequired.into()),
            Completion::Held(incomplete) => {
                let failure = error(incomplete.error);
                return Err(failure);
            }
        }
        Ok(true)
    }

    // Start only the next bounded ciphertext read after adopting a durable
    // receipt. This never enters, computes or saves a private component. Its
    // later consumer rechecks the original owner, confirmation, exact storage
    // observation, custody and current chain facts through the ordinary path.
    fn tally_prefetch_private_material(
        &mut self,
        state: &mut State,
        id: [u8; 32],
    ) -> Result<(), SpendError> {
        if state.completion.is_some() {
            return Ok(());
        }
        let Some(live) = state
            .live
            .as_mut()
            .filter(|live| live.owner.authority().is_current())
        else {
            return Ok(());
        };
        let Some(running) = live
            .signing
            .as_mut()
            .filter(|running| running.id == id && running.material.is_none())
        else {
            return Ok(());
        };
        let Some(private) = running
            .private
            .as_ref()
            .filter(|private| private.local_continuation_ready())
        else {
            return Ok(());
        };
        let stage = if running.entered.is_some() {
            MaterialStage::Compute(private.ordinal())
        } else {
            MaterialStage::Enter(private.ordinal())
        };
        if self.ledger.fixed_work_closed(&running.txid)?
            || !self
                .ledger
                .proposal_lifecycle(&running.txid)?
                .is_some_and(|lifecycle| {
                    lifecycle.permits_dispatch() && !lifecycle.chain_suppressed
                })
        {
            return Ok(());
        }
        // The read pool is independent of the retained Entered->Saved lane.
        // Capacity leaves the original uninvoked read for a later normal turn.
        if let Some(material) = self.tally_material(
            &state.policy,
            &live.owner,
            id,
            stage,
            &mut running.material,
            &mut state.completion,
        )? {
            running.material = Some((stage, Box::new(material)));
        }
        Ok(())
    }

    fn tally_begin_entry(
        &mut self,
        state: &mut State,
        checked: &Checked,
        reserved_lane: Option<journal_worker::Reservation>,
    ) -> Result<bool, SpendError> {
        if state.completion.is_some() {
            return Err(LedgerError::Pending.into());
        }
        let live = state.live.as_mut().ok_or(SpendError::Signing)?;
        let running = live.signing.as_mut().ok_or(SpendError::Signing)?;
        let ordinal = running
            .private
            .as_ref()
            .ok_or(SpendError::Signing)?
            .ordinal();
        // A window past its expiry height never becomes eligible again, so
        // this vector can never be entered. End the attempt now: waiting keeps
        // the single writer until the deadline for the same result. A stale
        // view or a changed creation block is still a wait, decided below.
        if state.view.as_ref().is_some_and(|view| {
            running
                .private
                .as_ref()
                .is_some_and(|private| private.next_window_expired(checked, view))
        }) {
            return Err(SpendError::Signing);
        }
        if running.material.is_none() {
            if let Some(view) = &state.view {
                view.trace_supply("private-enter-domain-dispatch");
            }
        }
        let Some(material) = self.tally_material(
            &state.policy,
            &live.owner,
            running.id,
            MaterialStage::Enter(ordinal),
            &mut running.material,
            &mut state.completion,
        )?
        else {
            return Ok(false);
        };
        #[cfg(test)]
        let reserved_lane = reserved_lane.or_else(|| state.next_test_lane.take());
        let lane = match reserved_lane.map_or_else(journal_worker::Reservation::new, Ok) {
            Ok(lane) => lane,
            Err(LedgerError::Capacity) => return Ok(false),
            Err(e) => return Err(e.into()),
        };
        let running = state
            .live
            .as_mut()
            .and_then(|live| live.signing.as_mut())
            .ok_or(SpendError::Signing)?;
        let private = running.private.as_mut().ok_or(SpendError::Signing)?;
        let view = state.view.as_ref().ok_or(SpendError::StaleChain)?;
        view.trace_supply("private-enter-domain-ready");
        // Preserve the original custody preflight before consuming entry.
        // No borrowed secret crosses into the storage worker.
        let pending = self.with_tally_material(&state.policy, material, |ledger, _signer| {
            view.trace_supply("private-enter");
            private.prepare_enter(ledger, checked, view)
        })?;
        state.completion = Some(Completion::Enter {
            id: running.id,
            flight: pending.dispatch(lane),
        });
        Ok(true)
    }

    fn tally_compute_and_save(
        &mut self,
        state: &mut State,
        checked: &Checked,
    ) -> Result<(), SpendError> {
        let live = state.live.as_mut().ok_or(SpendError::Signing)?;
        let running = live.signing.as_mut().ok_or(SpendError::Signing)?;
        let ordinal = running
            .private
            .as_ref()
            .ok_or(SpendError::Signing)?
            .ordinal();
        // The computation rechecks the payment-chain check and spends this
        // component if it has lapsed. A check that still stands but is about to
        // lapse could run out between here and that recheck, so wait for the
        // host's next check. Nothing is consumed, and neither the old check nor
        // the confirmation deadline is renewed. A check that is already missing
        // or ineligible is not a wait: it falls through to the recheck below.
        if self.ledger.musig2_chain_lapsing(&running.txid) {
            return Ok(());
        }
        // Keep the exact Entered receipt, completion lane and observed domain
        // while the host obtains current chain facts. The original reservation
        // and confirmation remain unchanged; this cannot revive a lost or
        // consumed private continuation.
        if running.material.is_some()
            && state
                .view
                .as_ref()
                .is_none_or(|view| !view.private_preparation_time_available())
        {
            // No private attempt has been consumed yet. Keep the original
            // domain read and Entered receipt while acquiring current facts.
            // Leave time for local preparation, but do not treat that reserve
            // as permission: source/expiry still have their final entry gate.
            // This never renews the old sample or the confirmation deadline.
            state.view = None;
            return Ok(());
        }
        let Some(material) = self.tally_material(
            &state.policy,
            &live.owner,
            running.id,
            MaterialStage::Compute(ordinal),
            &mut running.material,
            &mut state.completion,
        )?
        else {
            if state.completion.is_some() {
                if let Some(view) = &state.view {
                    view.trace_supply("private-compute-domain-dispatch");
                }
                // Keep the original sample across this read. Its age and source
                // are checked before taking material above, and eligibility is
                // checked again at the private gate. Yielding does not renew it.
            }
            return Ok(());
        };
        let running = state
            .live
            .as_mut()
            .and_then(|live| live.signing.as_mut())
            .ok_or(SpendError::Signing)?;
        let private = running.private.as_mut().ok_or(SpendError::Signing)?;
        let view = state.view.as_ref().ok_or(SpendError::StaleChain)?;
        view.trace_supply("private-compute-domain-ready");
        let (entered, lane) = running.entered.take().ok_or(SpendError::Signing)?;
        let computed = self.with_tally_material(&state.policy, material, |ledger, signer| {
            view.trace_supply("private-compute");
            private.compute(ledger, checked, signer, view, entered)
        })?;
        let pending = match private.prepare_save(&mut self.ledger, computed) {
            Ok(pending) => pending,
            Err(failure) => {
                if let Some(public) = private.take_public_completion() {
                    state.completion = Some(Completion::Held(SaveIncomplete {
                        public,
                        error: failure,
                    }));
                }
                return Err(error(failure));
            }
        };
        state.completion = Some(Completion::Save {
            id: running.id,
            flight: pending.dispatch(lane),
        });
        Ok(())
    }

    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_next_lane(
        &mut self,
        lane: journal_worker::Reservation,
    ) {
        self.tally.as_mut().unwrap().next_test_lane = Some(lane);
    }

    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_next_checkpoint_lane(
        &mut self,
        lane: journal_worker::Reservation,
    ) {
        self.tally.as_mut().unwrap().next_checkpoint_lane = Some(lane);
    }

    // Supply maintenance and signing preparation may interleave. Select the
    // vector's original worker without accidentally gating a supply checkpoint.
    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_next_vector_lane(
        &mut self,
        lane: journal_worker::Reservation,
    ) {
        self.tally.as_mut().unwrap().next_vector_lane = Some(lane);
    }

    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_next_allocation_lane(
        &mut self,
        lane: journal_worker::Reservation,
    ) {
        self.tally.as_mut().unwrap().next_allocation_lane = Some(lane);
    }
    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_next_generation_lane(
        &mut self,
        lane: journal_worker::Reservation,
    ) {
        self.tally.as_mut().unwrap().next_generation_lane = Some(lane);
    }
    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_next_domain_lane(
        &mut self,
        lane: journal_worker::Reservation,
    ) {
        self.tally.as_mut().unwrap().next_domain_lane = Some(lane);
    }
    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_next_maintenance_lane(
        &mut self,
        lane: journal_worker::Reservation,
    ) {
        self.tally.as_mut().unwrap().next_maintenance_lane = Some(lane);
    }
    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_next_notice_lane(
        &mut self,
        lane: journal_worker::Reservation,
    ) {
        self.tally.as_mut().unwrap().next_notice_lane = Some(lane);
    }
    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_next_activation_lane(
        &mut self,
        lane: journal_worker::Reservation,
    ) {
        self.tally.as_mut().unwrap().next_activation_lane = Some(lane);
    }

    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_next_confirmation_lane(
        &mut self,
        lane: journal_worker::Reservation,
    ) {
        self.tally.as_mut().unwrap().next_confirmation_lane = Some(lane);
    }
    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_next_public_approval_lane(
        &mut self,
        lane: journal_worker::Reservation,
    ) {
        self.tally.as_mut().unwrap().next_public_approval_lane = Some(Box::new(lane));
    }
    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_public_approval_pending(&self) -> bool {
        matches!(
            self.tally.as_ref().and_then(|s| s.completion.as_ref()),
            Some(Completion::PublicApproval(_))
        )
    }
    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_next_private_confirmation_lane(
        &mut self,
        lane: journal_worker::Reservation,
    ) {
        self.tally.as_mut().unwrap().next_private_confirmation_lane = Some(Box::new(lane));
    }
    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_confirmable_attempt(
        &self,
    ) -> Option<([u8; 32], [u8; 32])> {
        let signing = self.tally.as_ref()?.live.as_ref()?.signing.as_ref()?;
        signing.reserved.as_ref()?;
        let exchange = signing.exchange.as_ref()?;
        (!exchange.needs_confirmation_write()).then(|| (exchange.runtime(), exchange.attempt()))
    }
    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_private_confirmation_pending(&self) -> bool {
        matches!(
            self.tally.as_ref().and_then(|s| s.completion.as_ref()),
            Some(Completion::PrivateConfirmation { .. })
        )
    }

    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_next_observation_lane(
        &mut self,
        lane: journal_worker::Reservation,
    ) {
        self.tally.as_mut().unwrap().next_observation_lane = Some(lane);
    }

    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_preparation_pending(&self) -> bool {
        matches!(
            self.tally.as_ref().and_then(|s| s.completion.as_ref()),
            Some(Completion::Preparation { .. })
        )
    }

    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_reservation_pending(&self) -> bool {
        matches!(
            self.tally.as_ref().and_then(|s| s.completion.as_ref()),
            Some(Completion::Reservation { .. })
        )
    }
    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_binding_pending(&self) -> bool {
        matches!(
            self.tally.as_ref().and_then(|s| s.completion.as_ref()),
            Some(Completion::Binding { .. })
        )
    }

    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_signing_pending(&self) -> bool {
        self.tally
            .as_ref()
            .and_then(|s| s.live.as_ref())
            .is_some_and(|live| live.signing.is_some())
    }

    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_private_ready(&self) -> bool {
        self.tally
            .as_ref()
            .and_then(|s| s.live.as_ref())
            .and_then(|l| l.signing.as_ref())
            .is_some_and(|s| s.private.is_some())
    }

    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_expire_private_confirmation(&mut self) {
        self.tally
            .as_mut()
            .unwrap()
            .live
            .as_mut()
            .unwrap()
            .signing
            .as_mut()
            .unwrap()
            .private
            .as_mut()
            .unwrap()
            .test_expire_confirmation();
    }

    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_begin_entry(
        &mut self,
        checked: &Checked,
        lane: journal_worker::Reservation,
    ) {
        self.tally_test_load_material(false).unwrap();
        let mut state = self.tally.take().unwrap();
        let result = self.tally_begin_entry(&mut state, checked, Some(lane));
        self.tally = Some(state);
        assert!(result.unwrap());
    }

    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_compute_save(
        &mut self,
        checked: &Checked,
    ) -> Result<(), SpendError> {
        self.tally_test_load_material(true)?;
        let mut state = self.tally.take().unwrap();
        let result = self.tally_compute_and_save(&mut state, checked);
        self.tally = Some(state);
        result
    }

    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_public_held(&self) -> bool {
        self.tally
            .as_ref()
            .is_some_and(|s| matches!(s.completion, Some(Completion::Held(_))))
    }

    fn tally_material(
        &mut self,
        policy: &Policy,
        owner: &Owner,
        id: [u8; 32],
        stage: MaterialStage,
        material: &mut Option<(MaterialStage, Box<DomainObservation>)>,
        completion: &mut Option<Completion>,
    ) -> Result<Option<DomainObservation>, SpendError> {
        if completion.is_some() {
            return Err(LedgerError::Pending.into());
        }
        if let Some((observed_stage, value)) = material.take() {
            if observed_stage != stage {
                return Err(SpendError::Signing);
            }
            return Ok(Some(*value));
        }
        #[cfg(test)]
        let injected = MATERIAL_READER.with_borrow_mut(|slot| {
            if slot
                .as_ref()
                .is_some_and(|(target, phase, _)| *target == id && *phase == stage)
            {
                slot.take().map(|(_, _, reader)| reader)
            } else {
                None
            }
        });
        #[cfg(not(test))]
        let injected = None;
        let reader = match injected.map_or_else(Reader::new, Ok) {
            Ok(reader) => reader,
            Err(LedgerError::Capacity) => return Ok(None),
            Err(cause) => return Err(cause.into()),
        };
        let mut request = id.to_vec();
        request.extend(stage.bytes());
        let flight = self.tally_read_domain(policy, owner, &request, reader)?;
        *completion = Some(Completion::DomainRead {
            id,
            runtime: owner.runtime(),
            stage,
            flight: Box::new(flight),
        });
        Ok(None)
    }

    pub(super) fn tally_read_domain(
        &mut self,
        policy: &Policy,
        owner: &Owner,
        request: &[u8],
        reader: Reader,
    ) -> Result<DomainRead, SpendError> {
        use crate::runtime::{
            identity::{OperationId, OperationKey, OwnerGeneration},
            time::Deadline,
            SharedClock,
        };
        use crate::socket::seams::Entropy;
        let mut nonce = [0; 32];
        self.runtime.fill(&mut nonce).ok_or(SpendError::Signing)?;
        let operation = OperationKey::new(
            self.runtime_scope().map_err(|_| SpendError::Signing)?,
            OwnerGeneration::from_fresh_id(owner.runtime()).map_err(|_| SpendError::Signing)?,
            OperationId::from_id(nonce).map_err(|_| SpendError::Signing)?,
        );
        let clock = SharedClock::new().map_err(|_| SpendError::Signing)?;
        let now = clock.sample().map_err(|_| SpendError::Signing)?.monotonic;
        // This only bounds this read. Existing exchange, consent and chain
        // deadlines remain original and are checked by every later consumer.
        let deadline = Deadline::after(now, std::time::Duration::from_secs(15))
            .map_err(|_| SpendError::Signing)?;
        let scope = nonce_domain::Scope::from_policy(policy, self.identity.my_slot)
            .map_err(|_| SpendError::Signing)?;
        self.ledger
            .read_nonce_domain(
                &scope,
                operation,
                request,
                owner.authority(),
                clock,
                deadline,
                reader,
            )
            .map_err(Into::into)
    }

    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_material_reader(
        &self,
        id: [u8; 32],
        stage: u8,
        reader: Reader,
    ) {
        self.tally_test_material_reader_at(id, stage, 0, reader);
    }

    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_material_reader_at(
        &self,
        id: [u8; 32],
        stage: u8,
        ordinal: u8,
        reader: Reader,
    ) {
        let stage = match stage {
            0 => MaterialStage::Prepare,
            1 => MaterialStage::Bind,
            2 => MaterialStage::Enter(ordinal),
            3 => MaterialStage::Compute(ordinal),
            _ => panic!("unknown read stage"),
        };
        MATERIAL_READER.with_borrow_mut(|slot| {
            assert!(slot.is_none());
            *slot = Some((id, stage, reader));
        });
    }

    #[cfg(test)]
    fn tally_test_load_material(&mut self, compute: bool) -> Result<(), SpendError> {
        let mut state = self.tally.take().ok_or(SpendError::Signing)?;
        let result: Result<(), SpendError> = (|| {
            let live = state.live.as_mut().ok_or(SpendError::Signing)?;
            let running = live.signing.as_mut().ok_or(SpendError::Signing)?;
            let ordinal = running
                .private
                .as_ref()
                .ok_or(SpendError::Signing)?
                .ordinal();
            let stage = if compute {
                MaterialStage::Compute(ordinal)
            } else {
                MaterialStage::Enter(ordinal)
            };
            if let Some(material) = self.tally_material(
                &state.policy,
                &live.owner,
                running.id,
                stage,
                &mut running.material,
                &mut state.completion,
            )? {
                running.material = Some((stage, Box::new(material)));
            }
            Ok(())
        })();
        self.tally = Some(state);
        result?;
        let end = crate::clock::Instant::now() + std::time::Duration::from_secs(3);
        while !self.poll_tally_storage_completion()? {
            assert!(crate::clock::Instant::now() < end);
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        Ok(())
    }

    fn with_tally_material<T>(
        &mut self,
        policy: &Policy,
        material: DomainObservation,
        operation: impl FnOnce(
            &mut crate::store::orderings::Ledger,
            Signer<'_, '_>,
        ) -> Result<T, tally_signing::Error>,
    ) -> Result<T, SpendError> {
        let author = self.identity.my_slot;
        let musig = self.musig2_policy().cloned();
        let frost = self.frost_policy().cloned();
        let source = match self.fixed_scheme()? {
            Scheme::Musig2 => Preprocessor::musig2(
                musig.as_ref().ok_or(SpendError::NotFormed)?,
                author,
                &self.seal.secret,
                self.account.wallet_signer(),
            ),
            Scheme::Frost => {
                {
                    Preprocessor::frost(
                        frost.as_ref().ok_or(SpendError::NotFormed)?,
                        author,
                        &self.seal.secret,
                        self.frost_share.as_deref().ok_or(SpendError::Signing)?,
                    )
                }
            }
        };
        let scope = nonce_domain::Scope::from_policy(policy, author)
            .map_err(|_| SpendError::InvalidPayment)?;
        let domain = material.open(&self.ledger, &scope, &self.seal.secret)?;
        operation(
            &mut self.ledger,
            Signer {
                source: &source,
                domain: &domain,
            },
        )
        .map_err(error)
    }
    pub(in crate::table::member) fn tally_run_unusable(
        &self,
        checked: &Checked,
        plan: &crate::motion::sign_protocol::Plan,
        id: [u8; 32],
    ) -> Result<bool, SpendError> {
        if let Some(act) = self.ledger.fixed_act_lookup(id)? {
            if act.tally.as_ref().is_some_and(|s| s.complete()) {
                return Ok(false);
            }
            if act.tally.is_some()
                && self
                    .tally
                    .as_ref()
                    .and_then(|s| s.live.as_ref())
                    .and_then(|l| l.signing.as_ref())
                    .is_none_or(|s| s.id != id)
            {
                return Ok(true);
            }
        }
        let supply = self.ledger.tally_supply()?;
        let windows = self.ledger.nonce_windows()?;
        for (handle, mask) in &plan.claims {
            let Some(crate::motion::sign_protocol::ManifestOffer::Tally(offer)) = checked
                .manifest()
                .offers
                .iter()
                .find(|o| o.id().ok() == Some(*handle))
            else {
                return Ok(true);
            };
            let id_header = offer.header.id().map_err(|_| SpendError::InvalidPayment)?;
            let Some(local) = supply
                .windows
                .get(&id_header)
                .filter(|w| !w.retired && w.activated.is_some())
            else {
                return Ok(true);
            };
            if windows.windows.get(&local.allocation).is_none_or(|w| {
                w.retired.is_some()
                    || w.used() & mask != 0
                        && !w.claimed_by(crate::store::nonce_windows::Claim {
                            mask: *mask,
                            owner: checked.id(),
                            transcript: id,
                        })
            }) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}
