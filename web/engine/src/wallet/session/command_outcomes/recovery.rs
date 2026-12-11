//! One retained native recovery projection. Saved observations are not command
//! continuations; every mutation compares the exact original command payload.
use super::*;
use crate::wallet::{native_task, network_runtime::ExecutionToken};
use roundtable::elapsed::Deadline as NativeDeadline;
use roundtable::runtime::{recovery as shared, time::Deadline, NativeClock};
use std::task::Poll;

mod bridge;
pub use bridge::{BrowserTableQuery, BrowserTableQueryJob, BrowserTableQueryResult};
mod failure;
mod review;
pub(in crate::wallet::session) use failure::Controller as FailureController;
pub(in crate::wallet::session) use review::Controller as ReviewController;

type Outcome = AppCommandOutcome;
fn busy() -> BrowserError {
    BrowserError::Execution {
        status: crate::wallet::BrowserExecutionStatus::Deferred,
        details: "command recovery is pending".into(),
    }
}
fn stopped() -> BrowserError {
    BrowserError::Execution {
        status: crate::wallet::BrowserExecutionStatus::NeedsReconcile,
        details: "command recovery binding requires reconciliation".into(),
    }
}
fn expired() -> BrowserError {
    BrowserError::Execution {
        status: crate::wallet::BrowserExecutionStatus::Deadline,
        details: "command recovery original deadline expired".into(),
    }
}
pub(super) struct Source {
    holder: Arc<Mutex<command_store::Opening>>,
    pub(super) state: Arc<Mutex<SessionState>>,
    pub(super) token: ExecutionToken,
    clock: Mutex<NativeClock>,
    pub(super) deadline: NativeDeadline,
    pub(super) portable_deadline: Deadline,
    stopping: std::sync::atomic::AtomicBool,
    // Owned workers retain this slot even if the exported query is abandoned.
    query_slot: std::sync::OnceLock<Arc<()>>,
}
impl Source {
    pub(super) fn new(session: &BrowserTableSession) -> Result<Arc<Self>, BrowserError> {
        session.wallet_open_owner.check()?;
        let deadline = NativeDeadline::after(Duration::from_secs(10)).map_err(|_| expired())?;
        let mut clock = NativeClock::new().map_err(|_| stopped())?;
        let portable_deadline = clock.deadline_at(deadline).map_err(|_| expired())?;
        Ok(Arc::new(Self {
            holder: session.command_outcomes.clone(),
            state: session.inner.clone(),
            token: session.wallet_open_owner.clone(),
            clock: Mutex::new(clock),
            deadline,
            portable_deadline,
            stopping: std::sync::atomic::AtomicBool::new(false),
            query_slot: std::sync::OnceLock::new(),
        }))
    }
    pub(super) fn stop(&self) {
        self.stopping
            .store(true, std::sync::atomic::Ordering::Release);
    }
    pub(super) fn current(&self) -> Result<(), BrowserError> {
        self.sample().map(|_| ())
    }
    pub(super) fn sample(&self) -> Result<shared::Current, BrowserError> {
        if self.stopping.load(std::sync::atomic::Ordering::Acquire) {
            return Err(stopped());
        }
        self.token.check()?;
        if self.deadline.remaining().is_err() {
            return Err(expired());
        }
        let now = self
            .clock
            .lock()
            .map_err(|_| stopped())?
            .sample()
            .map_err(|_| stopped())?
            .monotonic;
        self.portable_deadline.check(now).map_err(|_| expired())?;
        Ok(shared::Current {
            owner: self.token.portable_owner()?,
            now,
        })
    }
    pub(super) fn matches(&self, session: &BrowserTableSession) -> Result<(), BrowserError> {
        if !Arc::ptr_eq(&self.state, &session.inner)
            || !Arc::ptr_eq(&self.holder, &session.command_outcomes)
        {
            return Err(stopped());
        }
        Ok(())
    }
}
struct Inspected {
    snapshot: storage::Snapshot,
    changed: bool,
}
/// What one inspection pass gives the query.
enum Inspection {
    Done(Inspected),
    /// A browser could not wait before anything was read: the same snapshot
    /// goes back to the query's next poll.
    NotYet(storage::Snapshot),
}
enum Work {
    Read,
    Inspect(storage::Snapshot),
    Write(storage::Snapshot),
}
enum Task {
    Read(command_store::jobs::Job<Option<storage::Snapshot>>),
    Inspect(native_task::Task<Result<Inspection, BrowserError>>),
    Write(command_store::jobs::Job<()>, Outcome),
}
type Flow = shared::Recovery<Work, Task, Outcome, BrowserError>;
struct Recovery {
    phase: Flow,
    id: String,
    source: Arc<Source>,
}
impl Recovery {
    fn new(session: &BrowserTableSession, id: String) -> Result<Self, BrowserError> {
        valid_id(&id)?;
        let source = Source::new(session)?;
        let phase = Flow::new(
            source.token.portable_owner()?,
            source.portable_deadline,
            Work::Read,
        );
        Ok(Self { phase, id, source })
    }
    fn poll(&mut self, session: &BrowserTableSession) -> Poll<Result<Outcome, BrowserError>> {
        self.phase.poll(&mut Adapter {
            session,
            source: &self.source,
            id: &self.id,
        })
    }
}
fn refusal(reason: shared::Refusal) -> BrowserError {
    match reason {
        shared::Refusal::Time(_) => expired(),
        _ => stopped(),
    }
}
fn terminal(error: BrowserError) -> BrowserError {
    match error {
        BrowserError::Execution {
            status: crate::wallet::BrowserExecutionStatus::Deferred,
            ..
        } => stopped(),
        error => error,
    }
}
struct Adapter<'a> {
    session: &'a BrowserTableSession,
    source: &'a Arc<Source>,
    id: &'a str,
}
impl shared::Host for Adapter<'_> {
    type Work = Work;
    type Task = Task;
    type Output = Outcome;
    type Value = Outcome;
    type Error = BrowserError;
    fn current(&mut self) -> Result<shared::Current, BrowserError> {
        self.source.matches(self.session)?;
        self.source.sample()
    }
    fn refusal(reason: shared::Refusal) -> BrowserError {
        refusal(reason)
    }
    fn terminal(error: BrowserError) -> BrowserError {
        terminal(error)
    }
    fn stop(&mut self) {
        self.source.stop();
    }
    fn dispatch(&mut self, work: Work) -> Result<shared::Dispatch<Work, Task>, BrowserError> {
        Ok(shared::Dispatch::Started(match work {
            Work::Read => Task::Read(storage::read_until_checked(
                self.session,
                self.id.into(),
                self.source.deadline,
                {
                    let source = self.source.clone();
                    move || source.current()
                },
            )?),
            Work::Inspect(snapshot) => {
                let worker = match native_task::Reserved::new("command-recovery-read") {
                    Ok(worker) => worker,
                    Err(BrowserError::Execution {
                        status: crate::wallet::BrowserExecutionStatus::Limited,
                        ..
                    }) => {
                        return Ok(shared::Dispatch::Pending(Work::Inspect(snapshot)));
                    }
                    Err(error) => return Err(error),
                };
                let source = self.source.clone();
                Task::Inspect(worker.start(move || inspect(source, snapshot))?)
            }
            Work::Write(snapshot) => {
                let source = self.source.clone();
                Task::Write(
                    storage::update_until(
                        self.session,
                        self.id.into(),
                        snapshot.digest,
                        &snapshot.saved,
                        source.deadline,
                        move || source.current(),
                    )?,
                    snapshot.saved.outcome,
                )
            }
        }))
    }
    fn poll_task(
        &mut self,
        task: &mut Task,
        stopping: bool,
    ) -> Poll<Result<shared::Next<Work, Outcome>, BrowserError>> {
        match task {
            Task::Read(job) => {
                if stopping {
                    job.stop();
                }
                job.poll().map(|result| {
                    Ok(match result? {
                        None => shared::Next::Output(not_found(self.id.into())),
                        Some(snapshot)
                            if snapshot.saved.outcome.status
                                != AppCommandStatus::NeedsReconcile =>
                        {
                            shared::Next::Output(snapshot.saved.outcome)
                        }
                        Some(snapshot) => shared::Next::Work(Work::Inspect(snapshot)),
                    })
                })
            }
            Task::Inspect(task) => task.poll().map(|result| {
                let inspected = match result?? {
                    Inspection::Done(inspected) => inspected,
                    Inspection::NotYet(snapshot) => {
                        return Ok(shared::Next::Work(Work::Inspect(snapshot)))
                    }
                };
                Ok(if inspected.changed {
                    shared::Next::Work(Work::Write(inspected.snapshot))
                } else {
                    shared::Next::Output(inspected.snapshot.saved.outcome)
                })
            }),
            Task::Write(job, outcome) => {
                if stopping {
                    job.stop();
                }
                job.poll()
                    .map(|result| result.map(|()| shared::Next::Output(outcome.clone())))
            }
        }
    }
    fn can_deliver(&mut self, _: &Outcome) -> Poll<Result<(), BrowserError>> {
        Poll::Ready(Ok(()))
    }
    fn finish(output: Outcome) -> Outcome {
        output
    }
}
fn not_found(operation_id: String) -> Outcome {
    Outcome {
        operation_id,
        status: AppCommandStatus::NotFound,
        txid: None,
        refresh_pending: false,
        execution_generation: None,
        invocation: AppCommandInvocation::NotStarted,
        signed: None,
    }
}
fn inspect(
    source: Arc<Source>,
    mut snapshot: storage::Snapshot,
) -> Result<Inspection, BrowserError> {
    loop {
        source.current()?;
        // Account for journal work already handed to this session's workers,
        // rather than waiting for another poller to. Nothing has been read yet,
        // so a browser that cannot wait hands the snapshot back.
        let wait = match source.state.try_lock() {
            Ok(mut state) => match state.settle_unowned(&source.state, Settle::Journal)? {
                StorageWait::Settled => Some(state),
                wait => {
                    if wait.wait(state, Duration::from_millis(5)).is_err() {
                        return Ok(Inspection::NotYet(snapshot));
                    }
                    None
                }
            },
            Err(std::sync::TryLockError::WouldBlock) => {
                if crate::wallet::wait::pause(Duration::from_millis(5)).is_err() {
                    return Ok(Inspection::NotYet(snapshot));
                }
                None
            }
            Err(_) => return Err(stopped()),
        };
        let Some(mut state) = wait else {
            continue;
        };
        // No command-journal guard is held while consulting the original Member.

        source.current()?;
        let result = if state.context.wallet_kind == BrowserTableWalletKind::PostQuantum {
            reconcile_p2mr(&mut state, &mut snapshot.saved)
        } else {
            reconcile(&state, &mut snapshot.saved)
        };
        drop(state);
        source.current()?;
        match result {
            Err(BrowserError::Execution {
                status: crate::wallet::BrowserExecutionStatus::Deferred,
                ..
            }) => {
                // A refused reconciliation leaves the saved record as it was.
                if crate::wallet::wait::pause(Duration::from_millis(5)).is_err() {
                    return Ok(Inspection::NotYet(snapshot));
                }
            }
            result => {
                return Ok(Inspection::Done(Inspected {
                    snapshot,
                    changed: result?,
                }))
            }
        }
    }
}

fn complete(saved: &mut SavedCommand) {
    saved.outcome.status = AppCommandStatus::Completed;
    saved.outcome.invocation = AppCommandInvocation::Completed;
    saved.outcome.refresh_pending = true;
}
/// A Post-quantum table's approval or decline that may have started: the coordinator's own
/// P2MR database says whether the consent or the decline was saved. Preparations are
/// proposals already listed among the motions; nothing else is reconciled here.
fn reconcile_p2mr(
    state: &mut SessionState,
    saved: &mut SavedCommand,
) -> Result<bool, BrowserError> {
    let (Some(txid), AppCommandInvocation::MayHaveStarted) =
        (saved.outcome.txid.as_deref(), saved.outcome.invocation)
    else {
        return Ok(false);
    };
    let txid = parse_txid(txid)?;
    let Some(decision) = state.p2mr_decision(&txid)? else {
        return Ok(false);
    };
    match &saved.command {
        Some(AppCommand::Approve { .. }) if decision.approved => {
            complete(saved);
            saved.outcome.signed = (!decision.signing).then_some(true);
            Ok(true)
        }
        Some(AppCommand::Approve { .. }) if decision.open => {
            saved.outcome.status = AppCommandStatus::ApprovalNotSaved;
            saved.outcome.refresh_pending = false;
            Ok(true)
        }
        Some(AppCommand::Decline) if decision.declined => {
            complete(saved);
            Ok(true)
        }
        Some(AppCommand::Decline) if decision.open && !decision.approved => {
            saved.outcome.status = AppCommandStatus::DeclineNotSaved;
            saved.outcome.refresh_pending = false;
            Ok(true)
        }
        _ => Ok(false),
    }
}
fn reconcile(state: &SessionState, saved: &mut SavedCommand) -> Result<bool, BrowserError> {
    if let Some(txid) = saved.outcome.txid.as_deref() {
        let txid = parse_txid(txid)?;
        // Settled receipts are history, including whether this owner approved.
        if let Some(history) = state.member.settled_payment(&txid).map_err(core_error)? {
            if matches!(saved.command, Some(AppCommand::Approve { .. })) {
                saved.outcome.signed = Some(history.approved_here);
            }
            complete(saved);
            return Ok(true);
        }
        if saved.outcome.invocation == AppCommandInvocation::MayHaveStarted {
            let id = sha256::Hash::hash(saved.outcome.operation_id.as_bytes()).to_byte_array();
            let retained = match &saved.command {
                Some(AppCommand::Decline) => state
                    .member
                    .retained_decline_operation(&txid, &id)
                    .map_err(core_error)?,
                Some(AppCommand::Resume { .. }) => match saved.review_commitment {
                    Some(review) => state
                        .member
                        .retained_resume_completion(&txid, &id, &review)
                        .map_err(core_error)?,
                    None => false,
                },
                // Older approval material cannot establish that a new
                // NotStarted command crossed its own invocation marker.
                Some(AppCommand::Approve { .. }) => match saved.review_commitment {
                    Some(review) => state
                        .member
                        .retained_approval_material(&state.evidence, &txid, review)
                        .map_err(core_error)?,
                    None => false,
                },
                _ => false,
            };
            if retained {
                if matches!(saved.command, Some(AppCommand::Approve { .. })) {
                    saved.outcome.signed = Some(true);
                }
                complete(saved);
                return Ok(true);
            }

            if let (Some(AppCommand::Approve { .. }), Some(review)) =
                (&saved.command, saved.review_commitment)
            {
                // Older binary markers have no opening id. Every approval invoked by
                // this binary writes one before mutation. The command journal is keyed
                // to this member's protected history and the old writer cannot own it.
                let reopened = saved.invocation_opening != Some(state.command_opening);
                match state
                    .member
                    .interrupted_tally_consent(&state.evidence, &txid, review, reopened)
                    .map_err(core_error)?
                {
                    Some(true) => {
                        complete(saved);
                        saved.outcome.signed = Some(false);
                        return Ok(true);
                    }
                    Some(false) => {
                        saved.outcome.status = AppCommandStatus::ApprovalNotSaved;
                        saved.outcome.refresh_pending = false;
                        return Ok(true);
                    }
                    None => {}
                }
            }
            // A terminal attempt recorded its failure after the worker returned. The
            // recovered journal has no matching local decline and this exact payment
            // is still eligible. Release only this failed decline for a new user action.
            // A crash with an unknown outcome or a storage error remains unresolved.
            if matches!(saved.command, Some(AppCommand::Decline))
                && saved.failure.is_some()
                && state
                    .member
                    .proposal_decline_eligible(&txid)
                    .map_err(core_error)?
            {
                saved.outcome.status = AppCommandStatus::DeclineNotSaved;
                saved.outcome.refresh_pending = false;
                return Ok(true);
            }
        }
    }
    if saved.preparation {
        let intent = sha256::Hash::hash(saved.outcome.operation_id.as_bytes()).to_byte_array();
        if let Some(association) = state
            .member
            .preparation_association(&intent)
            .map_err(core_error)?
        {
            if association.request_digest != saved.request {
                return Err(invalid("preparation request identity differs"));
            }
            saved.outcome.txid = Some(Txid::from_byte_array(association.txid).to_string());
            complete(saved);
            return Ok(true);
        }
    }
    Ok(false)
}

/// One bounded local projection slot. Another ID may service the current job,
/// but cannot replace it while pending. Terminal saved-fact replies can be
/// discarded for a different caller: a later lookup reads the durable facts.
#[derive(Default)]
pub(in crate::wallet::session) struct Controller {
    active: Option<Recovery>,
    retained: std::sync::Weak<()>,
}
impl Controller {
    fn take_owned(
        &mut self,
        session: &BrowserTableSession,
        id: String,
    ) -> Result<Recovery, BrowserError> {
        valid_id(&id)?;
        if self.retained.upgrade().is_some() || self.active.as_ref().is_some_and(|job| job.id != id)
        {
            return Err(busy());
        }
        // If compatibility polling already started this exact query, move that
        // original job, retaining its owner, clock, deadline and in-flight work.
        let job = match self.active.take() {
            Some(job) => job,
            None => Recovery::new(session, id)?,
        };
        let slot = Arc::new(());
        job.source
            .query_slot
            .set(slot.clone())
            .map_err(|_| stopped())?;
        self.retained = Arc::downgrade(&slot);
        Ok(job)
    }

    pub(in crate::wallet::session) fn outcome(
        &mut self,
        session: &BrowserTableSession,
        id: String,
    ) -> Result<Outcome, BrowserError> {
        if self.retained.upgrade().is_some() {
            return Err(busy());
        }
        if let Some(job) = &mut self.active {
            let same = job.id == id;
            match job.poll(session) {
                Poll::Pending => return Err(busy()),
                Poll::Ready(result) => {
                    self.active = None;
                    if same {
                        return result;
                    }
                }
            }
        }
        self.active = Some(Recovery::new(session, id)?);
        match self
            .active
            .as_mut()
            .expect("inserted recovery")
            .poll(session)
        {
            Poll::Pending => Err(busy()),
            Poll::Ready(result) => {
                self.active = None;
                result
            }
        }
    }
}
