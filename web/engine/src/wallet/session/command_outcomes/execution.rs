//! Retain outer command control separately from the native invocation boundary.
//! Polls perform no Member/file/network I/O. Relay delivery retains the original
//! owner and result on a bounded worker. Never replay a command to service a poll.
use super::*;
use crate::wallet::native_task;
use roundtable::runtime::{preflight::Preflight, stages as shared};
use std::{sync::atomic::AtomicBool, task::Poll};

mod delivery;
mod preparing;
mod protocol;

type Outcome = AppCommandOutcome;
type AttemptResult = Result<(String, bool), BrowserError>;
fn stopped() -> BrowserError {
    BrowserError::Execution {
        status: crate::wallet::BrowserExecutionStatus::NeedsReconcile,
        details: "command continuation consumed or binding stopped".into(),
    }
}
fn refusal(reason: shared::Refusal) -> BrowserError {
    match reason {
        shared::Refusal::Time(_) => BrowserError::Execution {
            status: crate::wallet::BrowserExecutionStatus::Deadline,
            details: "command original preflight deadline expired".into(),
        },
        _ => stopped(),
    }
}
struct Active {
    ready: Box<admission::Ready>,
    preflight: Preflight,
    attempt: u32,
    log: developer_log::DeveloperLogContext,
}
impl Active {
    fn new(
        session: &BrowserTableSession,
        ready: Box<admission::Ready>,
    ) -> Result<Box<Self>, BrowserError> {
        ready.matches(session)?;
        let preflight = ready.preflight()?;
        let id = &ready.saved.outcome.operation_id;
        let log =
            session
                .developer_log()
                .with_operation(&super::super::BrowserTableOperationContext {
                    operation_id: id.clone(),
                    parent_operation_id: None,
                    root_operation_id: Some(id.clone()),
                    trigger: if ready.saved.preparation {
                        "user.prepare"
                    } else {
                        "user.command"
                    }
                    .into(),
                });
        Ok(Box::new(Self {
            ready,
            preflight,
            attempt: 0,
            log,
        }))
    }
}
/// Move-only request for the trusted native compatibility caller. This carries
/// the original fresh reservation; it cannot be constructed from a saved row.
struct Attempt {
    active: Box<Active>,
    binding: Arc<()>,
}

/// Already-proven command result plus optional relay work. Consuming this
/// ticket cannot re-enter the protocol mutation or mint another attempt.
struct Delivery {
    deadline: roundtable::elapsed::Deadline,
    active: Box<Active>,
    binding: Arc<()>,
    receipt: protocol::Receipt,
    started: Instant,
    now: u64,
}

enum Event {
    Attempt(Attempt),
    Delivery(Delivery),
    Outcome(Outcome),
}
enum State {
    Admission(admission::Job),
    Ready(Box<Active>),
    Awaiting(u32),
    Preparing(preparing::Job),
    Protocol(protocol::Job),
    AwaitingDelivery(u32),
    Delivering(delivery::Job),
    Settlement(Settlement),
    Done,
}
pub(super) struct Job {
    cancel: Arc<AtomicBool>,
    binding: Arc<()>,
    state: State,
}
impl Job {
    pub(super) fn new(
        session: &BrowserTableSession,
        id: String,
        command: AppCommand,
        review: Option<Arc<BrowserTableReview>>,
    ) -> Result<Self, BrowserError> {
        let cancel = Arc::new(AtomicBool::new(false));
        let admission =
            admission::Job::new_stoppable(session, id, command, review, cancel.clone())?;
        Ok(Self {
            cancel,
            binding: Arc::new(()),
            state: State::Admission(admission),
        })
    }
    fn poll(&mut self, session: &BrowserTableSession) -> Poll<Result<Event, BrowserError>> {
        match std::mem::replace(&mut self.state, State::Done) {
            State::Admission(mut job) => match job.poll_recovering(session) {
                Poll::Pending => self.state = State::Admission(job),
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(admission::ResultKind::Existing(outcome))) => {
                    return Poll::Ready(Ok(Event::Outcome(outcome)))
                }
                Poll::Ready(Ok(admission::ResultKind::Fresh(ready))) => {
                    self.state = State::Ready(Active::new(session, ready)?)
                }
            },
            State::Ready(mut active) => {
                let next = active.ready.current(session).and_then(|current| {
                    match active.preflight.poll(current) {
                        Poll::Pending => Ok(None),
                        Poll::Ready(Ok(attempt)) => Ok(Some(attempt)),
                        Poll::Ready(Err(error)) => Err(refusal(error)),
                    }
                });
                match next {
                    Ok(None) => self.state = State::Ready(active),
                    Ok(Some(attempt)) => {
                        active.attempt = attempt;
                        self.state = State::Awaiting(attempt);
                        return Poll::Ready(Ok(Event::Attempt(Attempt {
                            active,
                            binding: self.binding.clone(),
                        })));
                    }
                    Err(error) => {
                        self.state =
                            State::Settlement(Settlement::new(session, active, Err(error))?)
                    }
                }
            }
            State::Awaiting(attempt) => self.state = State::Awaiting(attempt),
            State::Preparing(mut job) => match job.poll(session) {
                Poll::Pending => self.state = State::Preparing(job),
                Poll::Ready(result) => {
                    self.state = State::Settlement(Settlement::new(session, job.active, result)?);
                }
            },
            State::Protocol(mut job) => match job.poll(session) {
                Poll::Pending => self.state = State::Protocol(job),
                Poll::Ready(Ok(receipt)) if receipt.deliver => {
                    self.state = State::AwaitingDelivery(job.active.attempt);
                    return Poll::Ready(Ok(Event::Delivery(Delivery {
                        active: job.active,
                        binding: self.binding.clone(),
                        receipt,
                        started: job.started,
                        deadline: job.delivery_deadline,
                        now: job.now,
                    })));
                }
                Poll::Ready(result) => {
                    self.state = State::Settlement(Settlement::new(
                        session,
                        job.active,
                        result.and_then(protocol::Receipt::result),
                    )?);
                }
            },
            State::AwaitingDelivery(attempt) => self.state = State::AwaitingDelivery(attempt),
            State::Delivering(mut job) => match job.poll(session) {
                Poll::Pending => self.state = State::Delivering(job),
                Poll::Ready(result) => {
                    self.state = State::Settlement(Settlement::new(session, job.active, result)?);
                }
            },
            State::Settlement(mut job) => match job.poll(session) {
                Poll::Pending => self.state = State::Settlement(job),
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(Settled::Final(outcome))) => {
                    return Poll::Ready(Ok(Event::Outcome(outcome)))
                }
                Poll::Ready(Ok(Settled::Retry)) => self.state = State::Ready(job.active),
            },
            State::Done => return Poll::Ready(Err(stopped())),
        }
        Poll::Pending
    }

    fn start_preparation(
        &mut self,
        session: &BrowserTableSession,
        attempt: Attempt,
        now: u64,
    ) -> Result<(), BrowserError> {
        let prior = std::mem::replace(&mut self.state, State::Done);
        if !Arc::ptr_eq(&self.binding, &attempt.binding)
            || !matches!(prior, State::Awaiting(number) if number == attempt.active.attempt)
        {
            return Err(stopped());
        }
        let entry = attempt
            .active
            .ready
            .current(session)
            .and_then(|_| command_attempt_entry());
        self.state = match entry {
            Ok(_) => State::Preparing(preparing::Job::new(attempt.active, now)),
            Err(error) => State::Settlement(Settlement::new(session, attempt.active, Err(error))?),
        };
        Ok(())
    }
    fn start_protocol(
        &mut self,
        session: &BrowserTableSession,
        attempt: Attempt,
        now: u64,
    ) -> Result<(), BrowserError> {
        let prior = std::mem::replace(&mut self.state, State::Done);
        if !Arc::ptr_eq(&self.binding, &attempt.binding)
            || !matches!(prior, State::Awaiting(number) if number == attempt.active.attempt)
        {
            return Err(stopped());
        }
        let entry = attempt
            .active
            .ready
            .current(session)
            .and_then(|_| command_attempt_entry());
        self.state = match entry {
            Ok(_) => State::Protocol(protocol::Job::new(session, attempt.active, now)),
            Err(error) => State::Settlement(Settlement::new(session, attempt.active, Err(error))?),
        };
        Ok(())
    }
    fn start_delivery(
        &mut self,
        session: &BrowserTableSession,
        ticket: Delivery,
    ) -> Result<(), BrowserError> {
        let prior = std::mem::replace(&mut self.state, State::Done);
        if !Arc::ptr_eq(&self.binding, &ticket.binding)
            || !matches!(prior, State::AwaitingDelivery(number) if number == ticket.active.attempt)
        {
            return Err(stopped());
        }
        ticket.active.ready.matches(session)?;
        self.state = State::Delivering(delivery::Job::new(session, ticket));
        Ok(())
    }
    pub(super) fn cancellation(&self) -> Arc<AtomicBool> {
        self.cancel.clone()
    }
    /// Advance the same retained sequence at most one phase. Starting a phase
    /// dispatches bounded owned work; it never replays the original request.
    pub(super) fn poll_outcome(
        &mut self,
        session: &BrowserTableSession,
        now: u64,
    ) -> Poll<Result<Outcome, BrowserError>> {
        match self.poll(session) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(Event::Outcome(outcome))) => Poll::Ready(Ok(outcome)),
            Poll::Ready(Ok(Event::Delivery(delivery))) => {
                self.start_delivery(session, delivery)?;
                Poll::Pending
            }
            Poll::Ready(Ok(Event::Attempt(attempt))) => {
                if attempt.active.ready.saved.preparation {
                    self.start_preparation(session, attempt, now)?;
                } else {
                    self.start_protocol(session, attempt, now)?;
                }
                Poll::Pending
            }
        }
    }
    /// Compatibility callers wait on exactly the same sequence as the app handle.
    pub(super) fn wait(
        mut self,
        session: &BrowserTableSession,
        now: u64,
    ) -> Result<Outcome, BrowserError> {
        loop {
            match self.poll_outcome(session, now) {
                Poll::Pending => crate::wallet::wait::again(Duration::from_millis(1)),
                Poll::Ready(result) => return result,
            }
        }
    }
}

enum Work {
    Read(AttemptResult),
    Inspect(storage::Snapshot),
    Write(storage::Snapshot),
}
enum Task {
    Read(
        command_store::jobs::Job<Option<storage::Snapshot>>,
        Option<AttemptResult>,
    ),
    Inspect(native_task::Task<Result<storage::Snapshot, BrowserError>>),
    Write(command_store::jobs::Job<()>, Outcome),
}
enum Settled {
    Retry,
    Final(Outcome),
}
type Flow = shared::Sequence<Work, Task, Settled, BrowserError>;
struct Settlement {
    flow: Flow,
    active: Box<Active>,
    // Separate bounded local observation/write authority. Never supplied to the
    // retry reducer or used by perform_recorded_command.
    source: Arc<recovery::Source>,
    completed: Option<Outcome>,
}
impl Settlement {
    fn new(
        session: &BrowserTableSession,
        active: Box<Active>,
        result: AttemptResult,
    ) -> Result<Self, BrowserError> {
        active.ready.matches(session)?;
        let source = recovery::Source::new(session)?;
        let flow = Flow::new(
            source.token.portable_owner()?,
            source.portable_deadline,
            Work::Read(result),
        );
        Ok(Self {
            flow,
            active,
            source,
            completed: None,
        })
    }
    fn poll(&mut self, session: &BrowserTableSession) -> Poll<Result<Settled, BrowserError>> {
        let result = self.flow.poll(&mut Adapter {
            session,
            source: &self.source,
            active: &mut self.active,
            completed: &mut self.completed,
        });
        match result {
            Poll::Ready(Err(error)) => {
                self.source.matches(session)?;
                // Secondary completion retention failure must not invite replay.
                // Exact public/private output is already retained independently.
                if let Some(mut outcome) = self.completed.take() {
                    outcome.status = AppCommandStatus::NeedsReconcile;
                    outcome.refresh_pending = true;
                    Poll::Ready(Ok(Settled::Final(outcome)))
                } else {
                    Poll::Ready(Err(error))
                }
            }
            Poll::Ready(Ok(value)) => {
                self.completed = None;
                Poll::Ready(Ok(value))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}
struct Adapter<'a> {
    session: &'a BrowserTableSession,
    source: &'a Arc<recovery::Source>,
    active: &'a mut Active,
    completed: &'a mut Option<Outcome>,
}
impl shared::Host for Adapter<'_> {
    type Work = Work;
    type Task = Task;
    type Output = Settled;
    type Value = Settled;
    type Error = BrowserError;
    fn current(&mut self) -> Result<shared::Current, BrowserError> {
        self.source.matches(self.session)?;
        self.source.sample()
    }
    fn refusal(reason: shared::Refusal) -> BrowserError {
        refusal(reason)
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
    fn stop(&mut self) {
        self.source.stop();
    }
    fn dispatch(&mut self, work: Work) -> Result<shared::Dispatch<Work, Task>, BrowserError> {
        let id = &self.active.ready.saved.outcome.operation_id;
        Ok(shared::Dispatch::Started(match work {
            Work::Read(result) => Task::Read(
                storage::read_until(self.session, id.clone(), self.source.deadline)?,
                Some(result),
            ),
            Work::Inspect(snapshot) => {
                let worker = match native_task::Reserved::new("command-completion-observation") {
                    Ok(worker) => worker,
                    Err(BrowserError::Execution {
                        status: crate::wallet::BrowserExecutionStatus::Limited,
                        ..
                    }) => return Ok(shared::Dispatch::Pending(Work::Inspect(snapshot))),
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
                        id.clone(),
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
    ) -> shared::TaskPoll<Work, Settled, BrowserError> {
        match task {
            Task::Read(job, attempt) => {
                if stopping {
                    job.stop();
                }
                job.poll().map(|result| {
                    let mut snapshot = result?.ok_or_else(|| invalid("command reservation disappeared"))?;
                    if snapshot.saved.request != self.active.ready.request { return Err(invalid("command identity changed")); }
                    let result = attempt.take().expect("attempt observed once");
                    match result {
                        Err(error) => {
                            let failure = command_failure(&error);
                            let retryable = !stopping && self.active.ready.saved.preparation
                                && retry_preparation(&snapshot.saved.outcome, &failure);
                            let retry = self.active.preflight.observe(self.active.ready.current(self.session).ok(), retryable);
                            bitcoin_event(&self.active.log, "command.preflight", if retry { "retrying" } else { "failed" },
                                snapshot.saved.outcome.txid.as_deref(), "Command preflight result", || {
                                serde_json::json!({"attempt": self.active.attempt, "stage": failure.stage,
                                    "reason": failure.reason, "invocation": snapshot.saved.outcome.invocation})
                            });
                            if retry { return Ok(shared::Next::Output(Settled::Retry)); }
                            snapshot.saved.failure = Some(failure);
                            Ok(shared::Next::Work(Work::Write(snapshot)))
                        }
                        Ok((txid, refresh_pending)) => {
                            self.active.preflight.observe(None, false);
                            snapshot.saved.failure = None;
                            snapshot.saved.outcome.status = AppCommandStatus::Completed;
                            snapshot.saved.outcome.invocation = AppCommandInvocation::Completed;
                            snapshot.saved.outcome.txid = Some(txid);
                            snapshot.saved.outcome.refresh_pending = refresh_pending;
                            *self.completed = Some(snapshot.saved.outcome.clone());
                            Ok(shared::Next::Work(if matches!(snapshot.saved.command, Some(AppCommand::Approve { .. })) {
                                Work::Inspect(snapshot)
                            } else { Work::Write(snapshot) }))
                        }
                    }
                })
            }
            Task::Inspect(task) => task.poll().map(|result| {
                let snapshot = result??;
                *self.completed = Some(snapshot.saved.outcome.clone());
                Ok(shared::Next::Work(Work::Write(snapshot)))
            }),
            Task::Write(job, outcome) => {
                if stopping {
                    job.stop();
                }
                job.poll().map(|result| {
                    result?;
                    Ok(shared::Next::Output(Settled::Final(outcome.clone())))
                })
            }
        }
    }
    fn can_deliver(&mut self, _: &Settled) -> Poll<Result<(), BrowserError>> {
        Poll::Ready(Ok(()))
    }
    fn finish(output: Settled) -> Settled {
        output
    }
}
fn inspect(
    source: Arc<recovery::Source>,
    mut snapshot: storage::Snapshot,
) -> Result<storage::Snapshot, BrowserError> {
    source.current()?;
    // This advisory previously used an opportunistic Member lock. Preserve
    // that behavior while moving its potentially persistent reads off the poll.
    if let Some(txid) = snapshot.saved.outcome.txid.as_deref() {
        let txid = parse_txid(txid)?;
        let signed = source.state.try_lock().ok().and_then(|mut state| {
            // A Post-quantum approval signed once its signing is no longer pending.
            if state.context.wallet_kind == BrowserTableWalletKind::PostQuantum {
                return match state.member.p2mr_signing_pending(&txid) {
                    Ok(false) => Some(true),
                    Ok(true) | Err(_) => None,
                };
            }
            let evidence = state.evidence.clone();
            match state.member.observe_approval_signature(&evidence, &txid) {
                Ok(Poll::Ready(signed)) => Some(signed),
                Ok(Poll::Pending) | Err(_) => None,
            }
        });
        snapshot.saved.outcome.signed = signed;
        snapshot.saved.outcome.refresh_pending |= signed.is_none();
    }
    source.current()?;
    Ok(snapshot)
}
