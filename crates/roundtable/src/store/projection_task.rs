//! Bounded completion retention independent of a native worker's return value.
//! The host owns task capacity, the original Member/lease and live admission.
//! No thread, connection, replacement owner or private authority is created here.
use super::{tally_inventory_store::InventoryWrite, tally_session_evidence::SessionWrite};
use super::{
    Ledger, ProjectionObservation, ProjectionOutcome, ProjectionReadback, ProjectionReport,
};
use roundtable_core::runtime::{
    effects,
    identity::{OwnerGeneration, ProjectionKey},
    projections::{self, Pending},
    time::{Deadline, Moment},
};
use std::{
    panic::{catch_unwind, resume_unwind, AssertUnwindSafe},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    task::Poll,
};

pub(super) enum Write {
    Proposer(super::proposer_queue::Write),
    Notice(super::tally_notice_store::NoticeQueueWrite),
    NoticeCleanup(super::tally_notice_store::NoticeCleanupWrite),
    Session(SessionWrite),
    Inventory(InventoryWrite),
}
impl Write {
    fn complete(self, ledger: &mut Ledger) -> ProjectionReport {
        match self {
            Self::Proposer(write) => ledger.complete_proposer_queue_report(write),
            Self::Notice(write) => ledger.complete_tally_notice_queue_report(write),
            Self::NoticeCleanup(write) => ledger.complete_tally_notice_cleanup_report(write),
            Self::Session(write) => ledger.complete_session_checkpoint_report(write),
            Self::Inventory(write) => ledger.complete_peer_inventory_report(write),
        }
    }
}

struct Record {
    pending: Pending,
    terminal: bool,
    outcome: Option<ProjectionOutcome>,
    refusal: Option<effects::Error>,
    // Unexpected binding failure must not discard the native result either.
    rejected: Option<ProjectionReport>,
}
struct Shared {
    record: Mutex<Record>,
    stop: AtomicBool,
}

/// A copy of completion accounting, never a signing or continuation permit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProjectionCompletion {
    /// Original operation, phase and exact row plan.
    pub key: ProjectionKey,
    /// Reconciled is distinct from causal Committed.
    pub state: projections::State,
    /// Native transaction evidence, absent after cancellation or worker unwind.
    pub outcome: Option<ProjectionOutcome>,
    /// Positive admission or binding refusal, if one occurred.
    pub refusal: Option<effects::Error>,
}

/// The original Member must retain this handle through accounting and readback.
/// Polling reads only memory and never waits for SQL, a worker or a held mutex.
#[must_use = "retain on the original owner through completion and reconciliation"]
pub struct ProjectionFlight {
    shared: Arc<Shared>,
    readback: ProjectionReadback,
}
impl ProjectionFlight {
    /// Permanently prevent uninvoked work; invoked completion remains owed.
    /// The host separately serializes live revocation with actual invocation.
    pub fn stop(&self) {
        self.shared.stop.store(true, Ordering::Release);
    }
    /// Read an already published disposition, retaining the original record.
    pub fn poll(&self) -> Poll<ProjectionCompletion> {
        let mut record = match self.shared.record.try_lock() {
            Ok(record) => record,
            Err(std::sync::TryLockError::WouldBlock) => return Poll::Pending,
            Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
        };
        if self.shared.stop.load(Ordering::Acquire) {
            record.pending.stop();
        }
        if !record.terminal {
            return Poll::Pending;
        }
        Poll::Ready(ProjectionCompletion {
            key: record.pending.key(),
            state: record.pending.state(),
            outcome: record.outcome,
            refusal: record.refusal,
        })
    }
    /// Exact keys retained before invocation. Reading this value performs no I/O;
    /// its `observe` method belongs on the original or explicitly reopened worker.
    pub fn readback(&self) -> &ProjectionReadback {
        &self.readback
    }
    /// Account a completed uncertain attempt using exact operation-bound evidence.
    /// No reconciliation can race an unfinished invocation or renew its lifetime.
    pub fn reconcile(&self, observation: &ProjectionObservation) -> Result<(), effects::Error> {
        let mut record = match self.shared.record.try_lock() {
            Ok(record) => record,
            Err(std::sync::TryLockError::WouldBlock) => return Err(effects::Error::WrongState),
            Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
        };
        if !record.terminal {
            return Err(effects::Error::WrongState);
        }
        observation.reconcile(&mut record.pending)
    }
    /// Advisory original-lifetime check only. A dependent step still needs its
    /// own runtime authority and revision checks immediately before invocation.
    pub fn can_continue(&self, owner: OwnerGeneration, now: Moment) -> bool {
        if self.shared.stop.load(Ordering::Acquire) {
            return false;
        }
        let Ok(record) = self.shared.record.try_lock() else {
            return false;
        };
        record.terminal && record.pending.can_continue(owner, now)
    }
}
impl Drop for ProjectionFlight {
    fn drop(&mut self) {
        self.stop();
    }
}

/// One move-only native task. Execute on the original serialized storage worker;
/// it does synchronous SQL and must never run from an I/O-free controller poll.
/// Its result lives in ProjectionFlight, not in a thread's returned value.
#[must_use = "dispatch once or drop before invocation"]
pub struct ProjectionTask {
    write: Option<Write>,
    shared: Arc<Shared>,
    #[cfg(test)]
    hook: Option<Box<dyn Fn(bool) + Send>>,
}

pub(super) fn bind(
    write: Write,
    readback: ProjectionReadback,
    deadline: Deadline,
) -> (ProjectionTask, ProjectionFlight) {
    let shared = Arc::new(Shared {
        record: Mutex::new(Record {
            pending: Pending::offered(readback.key(), deadline),
            terminal: false,
            outcome: None,
            refusal: None,
            rejected: None,
        }),
        stop: AtomicBool::new(false),
    });
    (
        ProjectionTask {
            write: Some(write),
            shared: shared.clone(),
            #[cfg(test)]
            hook: None,
        },
        ProjectionFlight { shared, readback },
    )
}

impl ProjectionTask {
    /// The caller holds the original runtime admission/revoke guard and Ledger
    /// lease through invocation, supplying a fresh sample of the original clock.
    /// The original read is validated again inside the native write. Unwind
    /// poisons that Ledger, retains uncertainty, then resumes the same panic.
    pub fn run(mut self, ledger: &mut Ledger, owner: OwnerGeneration, now: Moment) {
        {
            let mut record = self.shared.record.lock().unwrap_or_else(|p| p.into_inner());
            if self.shared.stop.load(Ordering::Acquire) {
                record.pending.stop();
                record.refusal = Some(effects::Error::Revoked);
                record.terminal = true;
                return;
            }
            if let Err(error) = record.pending.invoke(owner, now) {
                record.refusal = Some(error);
                record.terminal = true;
                return;
            }
        }
        let write = self.write.take().expect("move-only projection task");
        let result = catch_unwind(AssertUnwindSafe(|| {
            #[cfg(test)]
            if let Some(hook) = &self.hook {
                hook(false);
            }
            let report = write.complete(ledger);
            #[cfg(test)]
            if let Some(hook) = &self.hook {
                hook(true);
            }
            self.publish(report);
        }));
        if let Err(panic) = result {
            ledger.require_reopen();
            self.unknown();
            resume_unwind(panic);
        }
    }
    fn publish(&self, report: ProjectionReport) {
        let mut record = self.shared.record.lock().unwrap_or_else(|p| p.into_inner());
        if self.shared.stop.load(Ordering::Acquire) {
            record.pending.stop();
        }
        let key = record.pending.key();
        let outcome = match report.into_parts(key) {
            Ok((outcome, _)) => outcome,
            Err((_, report)) => {
                record.rejected = Some(report);
                record.refusal = Some(effects::Error::Binding);
                let _ = record.pending.indeterminate();
                record.terminal = true;
                return;
            }
        };
        let result = match outcome {
            ProjectionOutcome::Fact(fact) => record
                .pending
                .completed(projections::Receipt { key, fact })
                .map(|_| ()),
            ProjectionOutcome::NotInvoked(_) => record.pending.not_invoked(),
            ProjectionOutcome::Aborted(_) => record.pending.aborted(),
            ProjectionOutcome::Indeterminate(_) => record.pending.indeterminate(),
        };
        record.outcome = Some(outcome);
        if let Err(error) = result {
            record.refusal = Some(error);
            let _ = record.pending.indeterminate();
        }
        record.terminal = true;
    }
    fn unknown(&self) {
        let mut record = self.shared.record.lock().unwrap_or_else(|p| p.into_inner());
        if !record.terminal {
            if record.pending.needs_completion() {
                let _ = record.pending.indeterminate();
            } else {
                record.pending.stop();
            }
            record.terminal = true;
        }
    }
    #[cfg(test)]
    pub(crate) fn test_hook(&mut self, hook: impl Fn(bool) + Send + 'static) {
        self.hook = Some(Box::new(hook));
    }
}
impl Drop for ProjectionTask {
    fn drop(&mut self) {
        self.unknown();
    }
}
