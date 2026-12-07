//! Native receive and receipt adoption on one original Member. The worker
//! retains the session lease, not the exported UI object. Receive work keeps
//! its captured admission; already-invoked receipt accounting needs no new one.
use super::*;
use crate::wallet::{native_task, network_runtime::ExecutionToken};
use roundtable::elapsed::Deadline as NativeDeadline;
use roundtable::{
    runtime::{
        identity::{OperationId, OperationKey},
        time::TimeError,
        ClockError, NativeClock,
    },
    store::{LedgerError, TallyIntakeExecution, TallyStorageAdmission},
};
use std::task::Poll;

#[derive(Default)]
pub(super) struct Worker {
    owner: Option<ExecutionToken>,
    task: Option<native_task::Task<()>>,
    // Advisory projection is separate, newly admitted work. Retain it across
    // completion polls so another receive batch cannot starve it indefinitely.
    projection_pending: bool,
    // The Member owns receipt/public bytes. Keep its adoption result here too,
    // independently of worker return, until the controller accounts it once.
    adoption: Option<Result<bool, roundtable::table::member::SpendError>>,
    adoption_failure: Option<roundtable::table::member::SpendError>,
    // The boundary fixture delays only the selected transaction's broadcast
    // admission. Every chain observation and every other transaction proceeds.
}
impl Worker {
    pub(super) fn retain_projection(&mut self) {
        self.projection_pending = true;
    }
    pub(super) fn projection_owed(&self) -> bool {
        self.projection_pending
    }
    pub(super) fn pending(&self) -> bool {
        self.task.is_some() || self.adoption.is_some() || self.adoption_failure.is_some()
    }
    pub(super) fn worker_running(&self) -> bool {
        self.task.as_ref().is_some_and(|task| !task.is_finished())
    }
    pub(super) fn failure(&self) -> Option<roundtable::table::member::SpendError> {
        self.adoption_failure
    }
}
/// Why one poll of the storage workers did not settle Tally storage
/// ([`SessionState::tally_step`]). A waiter needs to know: work its own
/// workers hold finishes once they run, anything else only through someone else.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum TallyStep {
    /// Nothing is left with the storage workers.
    Settled,
    /// A storage effect is queued or running. Once it has run, the next poll
    /// takes its result.
    Running,
    /// This poll took a result or refused expired raw work. The next poll goes
    /// on with no effect between.
    Advanced,
    /// Nothing could move: the completion pool is full, or a journal completion
    /// is not ready.
    Blocked,
}
#[derive(Clone, Copy)]
enum Kind {
    Receive,
    Peer,
    ProposerQueue,
}
impl Kind {
    fn trace_refusal(self, reason: &'static str) {
        #[cfg(debug_assertions)]
        if std::env::var_os("MDK_TALLY_TRACE").is_some() {
            let kind = match self {
                Self::Receive => "receive",
                Self::Peer => "peer",
                Self::ProposerQueue => "proposer_queue",
            };
            eprintln!("Tally raw storage refused: kind={kind} reason={reason}");
        }
        let _ = reason;
    }
    fn pending(member: &Member) -> Option<(Self, NativeDeadline)> {
        member
            .tally_receive_deadline()
            .map(|end| (Self::Receive, end))
            .or_else(|| {
                member
                    .tally_peer_storage_deadline()
                    .map(|end| (Self::Peer, end))
            })
            .or_else(|| {
                member
                    .tally_proposer_queue_deadline()
                    .map(|end| (Self::ProposerQueue, end))
            })
    }
    fn refuse(self, member: &mut Member, error: LedgerError) {
        match self {
            Self::Receive => member.refuse_tally_receive(error),
            Self::Peer => member.refuse_tally_peer_storage(error),
            Self::ProposerQueue => member.refuse_tally_proposer_queue(error),
        }
    }
    fn retain(
        self,
        member: &mut Member,
        execution: &TallyIntakeExecution,
    ) -> Result<(), LedgerError> {
        match self {
            Self::Receive => member.retain_tally_receive_execution(execution),
            Self::Peer => member.retain_tally_peer_execution(execution),
            Self::ProposerQueue => member.retain_tally_proposer_queue_execution(execution),
        }
    }
}
struct Admission(ExecutionToken);
/// Keep the original chain observation in the admission itself: storage may
/// progress before the command controller gets another chance to poll.
pub(super) fn original_admission(
    token: ExecutionToken,
    epoch: crate::wallet::electrum_transport::EvidenceEpoch,
    deadline: NativeDeadline,
) -> Arc<dyn TallyStorageAdmission + Send + Sync> {
    Arc::new(Admission(original_execution(token, epoch, deadline)))
}
/// Transfer the same observation/deadline to a raw storage job. Its caller must
/// finish the handoff before dropping the command phase that owns this token.
pub(super) fn original_execution(
    token: ExecutionToken,
    epoch: crate::wallet::electrum_transport::EvidenceEpoch,
    deadline: NativeDeadline,
) -> ExecutionToken {
    token.restricted(move || {
        if deadline.remaining().is_err() {
            return Err(crate::wallet::network_runtime::ExecutionError::Deadline);
        }
        if !epoch.is_current() {
            return Err(crate::wallet::network_runtime::ExecutionError::Canceled);
        }
        Ok(())
    })
}
impl TallyStorageAdmission for Admission {
    fn invoke(&self, work: &mut dyn FnMut()) -> Result<(), LedgerError> {
        let _permit = self.0.begin().map_err(|cause| {
            #[cfg(debug_assertions)]
            if std::env::var_os("MDK_TALLY_TRACE").is_some() {
                // ExecutionError has only the two closed, payload-free variants.
                eprintln!("Tally storage admission refused: reason={cause:?}");
            }
            let _ = cause;
            LedgerError::StaleProposal
        })?;
        work();
        Ok(())
    }
}
impl SessionState {
    pub(super) fn project_received_turn(
        &mut self,
        operation: &ExecutionToken,
    ) -> Result<bool, BrowserError> {
        if !self.tally_storage.projection_pending || self.delivery_read_priority()? {
            return Ok(false);
        }
        let _permit = operation.begin()?;

        let evidence = self.evidence.clone();
        let chain = self.chain.clone();
        self.project_motions(&evidence, &chain)?;
        self.tally_storage.projection_pending = false;
        Ok(true)
    }

    /// Already-invoked receipt accounting is independent of live deadlines.
    /// The only controller work is channel polling and bounded dispatch. Says
    /// why the poll did not settle.
    fn adoption_step(
        &mut self,
        original: &Arc<Mutex<SessionState>>,
    ) -> Result<TallyStep, BrowserError> {
        if let Some(error) = self.tally_storage.adoption_failure {
            return Err(core_error(error));
        }
        if let Some(result) = self.tally_storage.adoption.take() {
            self.revision = self.revision.saturating_add(1);
            if let Err(error) = result {
                // A completed negative transition can intentionally report a
                // known refusal (for example a retired inconsistent offer).
                // Only an unresolved duty or uncertain opening stays blocked.
                if self.member.tally_storage_completion_ready().is_some()
                    || error
                        == roundtable::table::member::SpendError::Store(LedgerError::ReopenRequired)
                {
                    self.tally_storage.adoption_failure = Some(error);
                } else if matches!(
                    error,
                    roundtable::table::member::SpendError::StaleChain
                        | roundtable::table::member::SpendError::Store(LedgerError::StaleProposal)
                ) && !self.tally_storage.pending()
                    && self.member.tally_receive_drained()
                {
                    // The original stage finished refusing its admission. Only
                    // a fully accounted, usable store can report a local refusal;
                    // pending/uncertain completion above remains terminal. A raw
                    // queue may expire normally without invalidating the session.
                    // This never renews that work, its owner or private permission.
                    let details = if error == roundtable::table::member::SpendError::StaleChain {
                        "Tally chain observation expired"
                    } else {
                        "Tally storage admission ended"
                    };
                    return Err(BrowserError::Execution {
                        status: crate::wallet::BrowserExecutionStatus::Deferred,
                        details: details.into(),
                    });
                }
                #[cfg(debug_assertions)]
                if std::env::var_os("MDK_TALLY_TRACE").is_some() {
                    eprintln!(
                        "Tally adoption refused: reason={} retained={} pending={}",
                        spend_reason(error),
                        self.tally_storage.adoption_failure.is_some(),
                        self.member.storage_pending()
                    );
                }
            }
            if !result.map_err(core_error)? {
                return Ok(TallyStep::Advanced);
            }
        }
        match self.member.tally_storage_completion_ready() {
            None => Ok(TallyStep::Settled),
            Some(false) => Ok(TallyStep::Blocked),
            Some(true) => self.start_adoption_step(original),
        }
    }

    fn start_adoption_step(
        &mut self,
        original: &Arc<Mutex<SessionState>>,
    ) -> Result<TallyStep, BrowserError> {
        let reserved = match native_task::Reserved::<()>::new("tally-adopt") {
            Ok(reserved) => reserved,
            Err(BrowserError::Execution {
                status: crate::wallet::BrowserExecutionStatus::Limited,
                ..
            }) => return Ok(TallyStep::Blocked),
            Err(error) => return Err(error),
        };
        let retained = original.clone();

        #[cfg(debug_assertions)]
        let trace_queued = std::env::var_os("MDK_TALLY_TRACE")
            .is_some()
            .then(Instant::now);
        self.tally_storage.task = Some(reserved.start(move || {
            #[cfg(debug_assertions)]
            let trace_started = trace_queued.map(|_| Instant::now());

            let mut state = retained.lock().unwrap_or_else(|p| p.into_inner());
            #[cfg(debug_assertions)]
            let trace_locked = trace_queued.map(|_| Instant::now());

            let result = state.member.poll_tally_storage_completion();
            state.tally_storage.adoption = Some(result);
            #[cfg(debug_assertions)]
            if let (Some(queued), Some(started), Some(locked)) =
                (trace_queued, trace_started, trace_locked)
            {
                eprintln!(
                    "Tally adoption timing: queue_us={} lock_us={} work_us={}",
                    started.duration_since(queued).as_micros(),
                    locked.duration_since(started).as_micros(),
                    locked.elapsed().as_micros()
                );
            }
        })?);
        Ok(TallyStep::Running)
    }

    /// Called in the same native turn that queues raw work. Later polls can
    /// dispatch only this token; capturing a new owner would revive old work.
    pub(super) fn capture_tally_storage(&mut self, original: &ExecutionToken) {
        if Kind::pending(&self.member).is_some() && self.tally_storage.owner.is_none() {
            self.tally_storage.owner = Some(original.clone());
        }
    }
    /// Metadata-only completion polling plus reserved worker dispatch. The
    /// caller already has the session through try-lock; SQL runs in the worker.
    pub(super) fn poll_tally_worker(
        &mut self,
        original: &Arc<Mutex<SessionState>>,
    ) -> Result<bool, BrowserError> {
        Ok(self.tally_step(original)? == TallyStep::Settled)
    }
    /// One poll of the Tally storage workers, saying why it did not settle.
    pub(super) fn tally_step(
        &mut self,
        original: &Arc<Mutex<SessionState>>,
    ) -> Result<TallyStep, BrowserError> {
        if let Some(task) = &mut self.tally_storage.task {
            match task.poll() {
                Poll::Pending => return Ok(TallyStep::Running),
                Poll::Ready(result) => {
                    self.tally_storage.task = None;
                    result?;
                }
            }
        }
        if let Some(result) = self.member.take_tally_receive_result() {
            #[cfg(debug_assertions)]
            if let Ok(drive) = &result {
                if std::env::var_os("MDK_TALLY_TRACE").is_some() {
                    eprintln!(
                        "Tally native receive result: at={} cooperative={} arrivals={}",
                        self.execution_now, drive.cooperative_yield, drive.arrivals
                    );
                }
            }
            self.revision = self.revision.saturating_add(1);
            // Earlier stages may already be durable when a later queue or
            // publication step refuses. Keep their display refresh owed.
            self.tally_storage.projection_pending = true;
            if let Err(error) = result {
                self.tally_storage.owner = None;
                if matches!(
                    error,
                    roundtable::table::member::DriveError::Ledger(LedgerError::StaleProposal)
                ) && !self.tally_storage.pending()
                    && self.member.tally_receive_drained()
                {
                    // The original raw turn has ended and every invoked effect
                    // is accounted. Keep its stale-admission refusal local so
                    // the app can acquire new evidence. Never replay the batch,
                    // renew its deadline or hide an unresolved storage duty.
                    return Err(BrowserError::Execution {
                        status: crate::wallet::BrowserExecutionStatus::Deferred,
                        details: "Tally receive admission ended".into(),
                    });
                }
                return Err(core_error(error));
            }
        }
        let Some((kind, queued_end)) = Kind::pending(&self.member) else {
            self.tally_storage.owner = None;
            return self.adoption_step(original);
        };
        let Some(owner) = self.tally_storage.owner.clone() else {
            kind.trace_refusal("missing_owner");
            kind.refuse(&mut self.member, LedgerError::StaleProposal);
            return Ok(TallyStep::Advanced);
        };
        let end = owner
            .deadline()
            .map_or(queued_end, |limit| queued_end.intersect(limit));
        let owner_status = owner.check();
        if owner_status.is_err() || end.remaining().is_err() {
            kind.trace_refusal(match owner_status {
                Err(crate::wallet::network_runtime::ExecutionError::Canceled) => "owner",
                Err(crate::wallet::network_runtime::ExecutionError::Deadline) | Ok(()) => {
                    "deadline"
                }
            });
            kind.refuse(&mut self.member, LedgerError::StaleProposal);
            return Ok(TallyStep::Advanced);
        }
        // Reserve before preparation or invocation; a full pool leaves the raw
        // event/batch and captured owner untouched until the original deadline.
        let reserved = match native_task::Reserved::<()>::new("tally-receive") {
            Ok(reserved) => reserved,
            Err(BrowserError::Execution {
                status: crate::wallet::BrowserExecutionStatus::Limited,
                ..
            }) => return Ok(TallyStep::Blocked),
            Err(error) => {
                kind.refuse(&mut self.member, LedgerError::ReopenRequired);
                return Err(error);
            }
        };
        let execution = (|| {
            let mut id = [0; 32];
            roundtable::entropy::fill(&mut id).map_err(|_| LedgerError::ContextMismatch)?;
            let operation = OperationId::from_id(id).map_err(|_| LedgerError::ContextMismatch)?;
            let key = OperationKey::new(
                self.member
                    .runtime_scope()
                    .map_err(|_| LedgerError::ContextMismatch)?,
                owner.portable_owner().map_err(|cause| match cause {
                    BrowserError::Execution {
                        status:
                            crate::wallet::BrowserExecutionStatus::Canceled
                            | crate::wallet::BrowserExecutionStatus::Deadline,
                        ..
                    } => LedgerError::StaleProposal,
                    _ => LedgerError::ContextMismatch,
                })?,
                operation,
            );
            let mut clock = NativeClock::new().map_err(|_| LedgerError::ContextMismatch)?;
            let deadline = clock.deadline_at(end).map_err(|cause| match cause {
                ClockError::Continuity(TimeError::Expired) => LedgerError::StaleProposal,
                _ => LedgerError::ContextMismatch,
            })?;
            TallyIntakeExecution::new(
                key,
                clock,
                deadline,
                match kind {
                    Kind::Receive => TallyIntakeExecution::MAX_RECEIVE_STAGES,
                    Kind::Peer => 2,
                    Kind::ProposerQueue => 1,
                },
            )
        })();
        let execution = match execution {
            Ok(execution) => execution,
            Err(error) => {
                kind.refuse(&mut self.member, error);
                if error == LedgerError::StaleProposal {
                    // Admission ended after the first check. The original work is
                    // still queued. Let the next poll account for its refusal.
                    return Ok(TallyStep::Advanced);
                }
                return Err(core_error(error));
            }
        };
        if let Err(error) = kind.retain(&mut self.member, &execution) {
            kind.refuse(&mut self.member, error);
            return Err(core_error(error));
        }
        let token = owner.restricted(move || {
            if end.remaining().is_ok() {
                Ok(())
            } else {
                Err(crate::wallet::network_runtime::ExecutionError::Deadline)
            }
        });
        let retained = original.clone();

        let task = reserved.start(move || {
            // The actual worker may wait for the original session. UI/controller
            // polls use try-lock and cannot queue behind this SQL ownership.
            let mut state = retained.lock().unwrap_or_else(|p| p.into_inner());

            let admission = Admission(token);
            match kind {
                Kind::Receive => {
                    let wallet = state.evidence.clone();
                    state
                        .member
                        .run_tally_receive(&wallet, execution, &admission);
                }
                Kind::Peer => state.member.run_tally_peer_storage(execution, &admission),
                Kind::ProposerQueue => state.member.run_tally_proposer_queue(execution, &admission),
            }

            // Member retains the outcome before this closure returns. The Arc
            // keeps the original lease alive through worker exit/last UI close.
        });
        match task {
            Ok(task) => self.tally_storage.task = Some(task),
            Err(error) => {
                kind.refuse(&mut self.member, LedgerError::ReopenRequired);
                return Err(error);
            }
        }
        Ok(TallyStep::Running)
    }
}
