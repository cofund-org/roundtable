//! Original-operation execution and bounded retention for a native receive job.
//! The host owns its reserved worker and original Member/SQLite lease.
use super::*;
#[path = "tally_notice_cleanup_execution.rs"]
mod cleanup;
#[path = "tally_notice_execution.rs"]
mod notice;
#[path = "proposer_queue_execution.rs"]
mod proposer;
use crate::runtime::{
    identity::{OperationKey, Phase},
    time::Deadline,
    NativeClock,
};
use roundtable_core::runtime::projections::State;
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    task::Poll,
};

/// Native admission supplied by the actual execution owner. Implementations
/// check revocation/deadline and hold their completion permit through `work`.
/// Call it synchronously at most once; do not queue, retain, or retry the callback.
/// A refusal before calling it must return an error without invoking it.
pub trait TallyStorageAdmission {
    /// Linearize this invocation against revocation using the native owner's
    /// existing guard. Merely matching operation labels is not admission.
    fn invoke(&self, work: &mut dyn FnMut()) -> Result<(), LedgerError>;
}

/// Maximum retained projections in one bounded ordinary receive turn: two
/// stages for each of the pump's at most 64 authenticated opens and one notice queue/cleanup unit.
const MAX_STAGES: usize = crate::table::pump::MAX_OPENS_PER_TURN * 2 + 1;

/// Independently retained flights exist before invocation and survive a panic
/// during a later preparation. This object retains no Member or writer lease.
#[derive(Clone)]
pub struct TallyIntakeReceipts(Arc<Retention>);
struct Retention {
    flights: Mutex<Vec<Arc<ProjectionFlight>>>,
    stopped: AtomicBool,
}
impl TallyIntakeReceipts {
    /// Identity of the same pre-invocation retention record, without I/O.
    pub fn same_execution(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// Bounded, nonblocking accounting of retained projections only. No SQL or
    /// thread join. Ready (even empty) does not mean the receive job has ended:
    /// its original owner separately retains raw/preparing/worker completion.
    pub fn poll(&self) -> Poll<Vec<ProjectionCompletion>> {
        let flights = match self.0.flights.try_lock() {
            Ok(flights) => flights,
            Err(_) => return Poll::Pending,
        };
        let mut complete = Vec::with_capacity(flights.len());
        for flight in flights.iter() {
            match flight.poll() {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(outcome) => complete.push(outcome),
            }
        }
        Poll::Ready(complete)
    }
    /// All retained invocations have a known terminal disposition. This says
    /// nothing about queued work or live signing/relay authority.
    pub fn accounted(&self) -> bool {
        matches!(self.poll(), Poll::Ready(ref outcomes)
            if outcomes.iter().all(|outcome| outcome.state != State::Indeterminate))
    }
    /// Retire uninvoked work without discarding already-invoked outcomes.
    /// This acquires only the short metadata lock, never the store or a worker.
    pub fn stop(&self) {
        self.0.stopped.store(true, Ordering::Release);
        let flights = self.0.flights.lock().unwrap_or_else(|p| p.into_inner());
        for flight in flights.iter() {
            flight.stop();
        }
    }
    /// Exact same-history readback of uncertain projections. This performs SQL
    /// and must run on the storage worker after the old invocation has ended.
    /// It cannot revive a stopped receive job or claim a causal commit.
    pub fn reconcile(&self, ledger: &Ledger) -> Result<(), LedgerError> {
        let flights = self
            .0
            .flights
            .try_lock()
            .map_err(|_| LedgerError::Pending)?
            .clone();
        for flight in flights {
            let complete = match flight.poll() {
                Poll::Pending => return Err(LedgerError::Pending),
                Poll::Ready(complete) => complete,
            };
            if complete.state == State::Indeterminate {
                flight
                    .reconcile(&flight.readback().observe(ledger)?)
                    .map_err(|_| LedgerError::ContextMismatch)?;
            }
        }
        Ok(())
    }
}

/// Native stage executor for one original bounded receive operation. Creating
/// this does not reserve a worker or grant admission. The host retains receipts
/// separately before moving this executor into its original session worker.
pub struct TallyIntakeExecution {
    operation: OperationKey,
    phase: Phase,
    clock: NativeClock,
    deadline: Deadline,
    retained: TallyIntakeReceipts,
    limit: usize,
    #[cfg(test)]
    hook: Option<Box<dyn Fn(bool) + Send>>,
}
impl TallyIntakeExecution {
    /// Capacity reserved before one receive job: two peer projections per open
    /// plus one public notice queue or cleanup projection in its original turn tail.
    pub const MAX_RECEIVE_STAGES: usize = MAX_STAGES;

    /// Preserve the original clock/deadline and reserve bounded receipt capacity
    /// before any candidate preparation or invocation. No fallback or renewal.
    pub fn new(
        operation: OperationKey,
        clock: NativeClock,
        deadline: Deadline,
        limit: usize,
    ) -> Result<Self, LedgerError> {
        if limit == 0 || limit > MAX_STAGES {
            return Err(LedgerError::Capacity);
        }
        let mut flights = Vec::new();
        flights
            .try_reserve_exact(limit)
            .map_err(|_| LedgerError::Capacity)?;
        Ok(Self {
            operation,
            phase: Phase::FIRST,
            clock,
            deadline,
            retained: TallyIntakeReceipts(Arc::new(Retention {
                flights: Mutex::new(flights),
                stopped: AtomicBool::new(false),
            })),
            limit,
            #[cfg(test)]
            hook: None,
        })
    }
    /// Original operation identity; a label, not live admission.
    pub fn operation(&self) -> OperationKey {
        self.operation
    }
    /// Keep this on the original owner through preparation, invocation, all
    /// later stages and worker exit. It never keeps that owner alive itself.
    pub fn receipts(&self) -> TallyIntakeReceipts {
        self.retained.clone()
    }
    fn now(&mut self) -> Result<crate::runtime::time::Moment, LedgerError> {
        fn stale(reason: &'static str) -> LedgerError {
            #[cfg(debug_assertions)]
            if std::env::var_os("MDK_TALLY_TRACE").is_some() {
                eprintln!("Tally intake refused: reason={reason}");
            }
            #[cfg(test)]
            TallyIntakeExecution::test_trace_refusal(reason);
            let _ = reason;
            LedgerError::StaleProposal
        }
        if self.retained.0.stopped.load(Ordering::Acquire) {
            return Err(stale("stopped"));
        }
        let now = self.clock.sample().map_err(|_| stale("clock"))?.monotonic;
        self.deadline.check(now).map_err(|_| stale("deadline"))?;
        Ok(now)
    }
    /// Execute ordered public projections on the original storage worker.
    /// Every stage gets fresh time and actual native admission. Facts are
    /// published independently before examining whether continuation is live.
    pub fn run(
        &mut self,
        intake: TallyIntake,
        ledger: &mut Ledger,
        admission: &dyn TallyStorageAdmission,
    ) -> Result<TallyIntakeOutcome, LedgerError> {
        self.run_observed(intake, ledger, admission, |_, _| {})
    }

    /// Observe only completed public storage work before any later cancellation
    /// or return loss. The passive observer must not invoke work or grant authority;
    /// the ordinary result and every continuation/admission check stay unchanged.
    pub(crate) fn run_observed(
        &mut self,
        mut intake: TallyIntake,
        ledger: &mut Ledger,
        admission: &dyn TallyStorageAdmission,
        mut observe: impl FnMut(&TallyIntakeContinuation, &ProjectionFlight),
    ) -> Result<TallyIntakeOutcome, LedgerError> {
        loop {
            self.now()?;
            let mut raw = Some(intake);
            let mut prepared = None;
            admission.invoke(&mut || {
                prepared = Some(
                    raw.take()
                        .expect("admission callback invoked once")
                        .prepare(ledger),
                );
            })?;
            let prepared = prepared
                .ok_or(LedgerError::ContextMismatch)?
                .map_err(|failure| failure.error())?;
            let prepared = match prepared {
                TallyIntakeStep::Complete(outcome) => return Ok(outcome),
                TallyIntakeStep::Prepared(prepared) => prepared,
            };
            self.projection_capacity()?;
            let (task, flight, continuation) = prepared
                .bind(ledger, self.operation, self.phase, self.deadline)
                .map_err(|failure| failure.error())?;
            let flight =
                self.invoke_projection_observed(task, flight, ledger, admission, |flight| {
                    observe(&continuation, flight)
                })?;
            let now = self.now()?;
            intake = match continuation.resume(&flight, self.operation.owner(), now) {
                Ok(TallyIntakeAdvance::Continue(next)) => next,
                Ok(TallyIntakeAdvance::Stopped(_)) => {
                    #[cfg(test)]
                    Self::test_trace_refusal("projection_continuation_stopped");
                    return Err(LedgerError::StaleProposal);
                }
                Err((error, _continuation)) => return Err(error),
            };
        }
    }
    fn projection_capacity(&self) -> Result<(), LedgerError> {
        if self
            .retained
            .0
            .flights
            .lock()
            .map_err(|_| LedgerError::ReopenRequired)?
            .len()
            >= self.limit
        {
            return Err(LedgerError::Capacity);
        }
        Ok(())
    }
    fn invoke_projection(
        &mut self,
        task: ProjectionTask,
        flight: ProjectionFlight,
        ledger: &mut Ledger,
        admission: &dyn TallyStorageAdmission,
    ) -> Result<Arc<ProjectionFlight>, LedgerError> {
        self.invoke_projection_observed(task, flight, ledger, admission, |_| {})
    }
    fn invoke_projection_observed(
        &mut self,
        task: ProjectionTask,
        flight: ProjectionFlight,
        ledger: &mut Ledger,
        admission: &dyn TallyStorageAdmission,
        mut observe: impl FnMut(&ProjectionFlight),
    ) -> Result<Arc<ProjectionFlight>, LedgerError> {
        self.projection_capacity()?;
        let next_phase = self.phase.next().map_err(|_| LedgerError::Capacity)?;
        #[cfg(test)]
        let mut task = task;
        #[cfg(test)]
        if let Some(hook) = self.hook.take() {
            task.test_hook(hook);
        }
        let flight = Arc::new(flight);
        self.retained
            .0
            .flights
            .lock()
            .map_err(|_| LedgerError::ReopenRequired)?
            .push(flight.clone());
        self.phase = next_phase;
        let mut task = Some(task);
        let mut sampled = Ok(());
        admission.invoke(&mut || {
            // Fresh time adjacent to invocation, after actual native admission.
            match self.now() {
                Ok(now) => {
                    task.take().expect("admission callback invoked once").run(
                        ledger,
                        self.operation.owner(),
                        now,
                    );
                    // The exact flight has published its native disposition.
                    // Observe it before a later guard/deadline refuses the job.
                    observe(&flight);
                }
                Err(error) => sampled = Err(error),
            }
        })?;
        sampled?;
        if task.is_some() {
            return Err(LedgerError::ContextMismatch);
        }
        Ok(flight)
    }
}

#[cfg(test)]
impl TallyIntakeExecution {
    // Opt-in, failure-only diagnostic for the original maximum-workload run.
    // Static labels only; capped across the whole process. Never grants retry
    // or changes the error, owner, original deadline or retained receipts.
    pub(crate) fn test_trace_refusal(reason: &'static str) {
        use std::sync::atomic::AtomicUsize;
        static REMAINING: AtomicUsize = AtomicUsize::new(32);
        if std::env::var_os("MDK_TALLY_REFUSALS").is_some()
            && REMAINING
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
                    left.checked_sub(1)
                })
                .is_ok()
        {
            eprintln!("Tally original receive refusal: reason={reason}");
        }
    }

    pub(crate) fn test_hook(&mut self, hook: impl Fn(bool) + Send + 'static) {
        self.hook = Some(Box::new(hook));
    }
    pub(crate) fn test_new(
        scope: crate::runtime::identity::Scope,
        end: crate::elapsed::Deadline,
        limit: usize,
    ) -> Self {
        use crate::runtime::identity::{OperationId, OwnerGeneration};
        let mut id = [0; 32];
        crate::entropy::fill(&mut id).unwrap();
        let operation = OperationKey::new(
            scope,
            OwnerGeneration::from_fresh_id(id).unwrap(),
            OperationId::from_id(id).unwrap(),
        );
        let mut clock = NativeClock::new().unwrap();
        let deadline = clock.deadline_at(end).unwrap();
        Self::new(operation, clock, deadline, limit).unwrap()
    }
    pub(crate) fn test_admission() -> impl TallyStorageAdmission {
        struct Fixture;
        impl TallyStorageAdmission for Fixture {
            fn invoke(&self, work: &mut dyn FnMut()) -> Result<(), LedgerError> {
                work();
                Ok(())
            }
        }
        Fixture
    }
}
