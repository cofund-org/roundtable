//! Retained protocol acquisition, mutation and advisory projection. Delivery is
//! a separate retained stage; it cannot replay this mutation.
use super::*;
use crate::wallet::network_runtime::ExecutionToken;
use roundtable::elapsed::Deadline as NativeDeadline;
use std::sync::atomic::{AtomicBool, Ordering};
mod signing;

struct StopOnDrop(Arc<AtomicBool>);
impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}
enum Action {
    Decline(Arc<BrowserTableReview>),
    Republish(Txid),
    Signing(Box<signing::Acquired>),
}
impl Action {
    fn capture(ready: &admission::Ready) -> Result<Self, BrowserError> {
        match &ready.command {
            AppCommand::Decline => ready
                .review
                .clone()
                .map(Self::Decline)
                .ok_or_else(|| invalid("command requires the retained review")),
            AppCommand::Republish { txid } => Ok(Self::Republish(parse_txid(txid)?)),
            _ => Err(stopped()),
        }
    }
}
#[derive(Clone, Copy)]
pub(super) struct Receipt {
    pub(super) txid: Txid,
    pub(super) deliver: bool,
    pub(super) approval: bool,
    refresh_pending: bool,
}
impl Receipt {
    pub(super) fn result(self) -> AttemptResult {
        Ok((self.txid.to_string(), self.refresh_pending))
    }
}
enum Mutation {
    Complete(Receipt),

    AwaitApproval(signing::Pending),
    /// A browser could not wait for storage or a turn before the marker: the
    /// untouched action goes back to the command's next poll.
    NotYet(Action),
}
struct Source {
    commands: Arc<Mutex<command_store::Opening>>,
    state: Arc<Mutex<SessionState>>,
    token: ExecutionToken,
    deadline: NativeDeadline,
    recorded: RecordedCommand,
    started: Instant,
    phase_deadline: NativeDeadline,
    log: developer_log::DeveloperLogContext,
    now: u64,
}
fn try_guard<T>(lock: &Mutex<T>) -> Result<Option<std::sync::MutexGuard<'_, T>>, BrowserError> {
    match lock.try_lock() {
        Ok(value) => Ok(Some(value)),
        Err(std::sync::TryLockError::WouldBlock) => Ok(None),
        Err(error) => Err(command_store::lock_error(error)),
    }
}
impl Source {
    fn current(&self) -> Result<(), BrowserError> {
        self.token.check()?;
        if self.deadline.remaining().is_err() {
            return Err(refusal(shared::Refusal::Time(
                roundtable::runtime::time::TimeError::Expired,
            )));
        }
        Ok(())
    }
    fn mutate(&self, action: Action) -> Result<Mutation, BrowserError> {
        loop {
            self.current()?;
            if let Some(mut state) = try_guard(&self.state)? {
                if !Arc::ptr_eq(&self.commands, &state.command_store) {
                    return Err(stopped());
                }
                if matches!(action, Action::Signing(_) | Action::Decline(_)) {
                    if let Action::Signing(acquired) = &action {
                        acquired.current()?;
                    }
                    // Earlier relay/storage work keeps its captured owner.
                    // Drain that completion before the invocation marker; do
                    // not retry approval or acquire replacement chain facts.
                    let wait = state.storage_wait(&self.state, Settle::Wallet)?;
                    if wait != StorageWait::Settled {
                        drop(state);

                        if wait.wait((), Duration::from_millis(5)).is_err() {
                            return Ok(Mutation::NotYet(action));
                        }
                        continue;
                    }
                }
                // Never wait for the journal while holding Member: other
                // journal jobs may be waiting for that same Member.
                if let Some(mut commands) = try_guard(&self.commands)? {
                    self.current()?;
                    if let Action::Signing(acquired) = &action {
                        acquired.preflight(&mut state)?;
                    }
                    let _marker = self.token.begin()?;
                    self.recorded.mark_invoked(&mut commands, &self.token)?;
                    drop(commands);

                    self.current()?;
                    if let Action::Signing(acquired) = &action {
                        acquired.current()?;
                    }
                    let _mutation = self.token.begin()?;
                    let now = if matches!(action, Action::Signing(_)) {
                        self.now.saturating_add(self.started.elapsed().as_secs())
                    } else {
                        self.now
                    };
                    let receipt = match action {
                        Action::Decline(review) => {
                            let operation = self.recorded.association().0;
                            let evidence = state.evidence.clone();
                            state
                                .member
                                .decline_motion(
                                    &evidence,
                                    review.review.payment()?,
                                    operation,
                                    self.now,
                                )
                                .map_err(|error| {
                                    BrowserError::protocol(&format!(
                                        "decline.{}",
                                        spend_reason(error)
                                    ))
                                })?;
                            Mutation::Complete(Receipt {
                                txid: review.review.txid(),
                                deliver: true,
                                approval: false,
                                refresh_pending: true,
                            })
                        }
                        Action::Republish(txid) => {
                            state
                                .member
                                .republish_motion(&txid, self.now)
                                .map_err(core_error)?;
                            Mutation::Complete(Receipt {
                                txid,
                                deliver: false,
                                approval: false,
                                refresh_pending: true,
                            })
                        }
                        Action::Signing(acquired) => acquired.commit(
                            &mut state,
                            self.recorded.association().0,
                            now,
                            &self.token,
                        )?,
                    };
                    state.execution_now = now;
                    state.revision = state.revision.saturating_add(1);

                    // A positive receipt records the already-completed action.
                    // It remains a fact if authority ends during cleanup.
                    return Ok(receipt);
                }
            }
            // Before the marker: where this platform cannot wait for a turn,
            // the untouched action goes back.
            if crate::wallet::wait::pause(Duration::from_millis(5)).is_err() {
                return Ok(Mutation::NotYet(action));
            }
        }
    }
    fn project(&self, mut receipt: Receipt) -> Result<Receipt, BrowserError> {
        loop {
            self.current()?;
            if let Some(mut state) = try_guard(&self.state)? {
                self.current()?;
                let _projection = self.token.begin()?;
                let evidence = state.evidence.clone();
                let chain = state.chain.clone();
                let contributions = !receipt.approval
                    || matches!(
                        state
                            .member
                            .observe_approval_signature(&evidence, &receipt.txid),
                        Ok(Poll::Ready(_))
                    );
                state.project_motions(&evidence, &chain)?;
                let snapshot = state.snapshot()?;
                if receipt.approval {
                    receipt.refresh_pending = !contributions;
                    self.log.observe_state(&snapshot);
                }
                return Ok(receipt);
            }
            crate::wallet::wait::pause(Duration::from_millis(5))?;
        }
    }
}
enum Work {
    Capture(Result<Arc<signing::Request>, BrowserError>),
    Acquire(Arc<signing::Captured>),
    Mutate(Result<Action, BrowserError>),
    Project(Receipt),

    Approval(signing::Pending),
}
enum Task {
    Capture(native_task::Task<Result<signing::Capture, BrowserError>>),
    Acquire(native_task::Task<Result<signing::Acquired, BrowserError>>),
    Mutate(native_task::Task<Result<Mutation, BrowserError>>),

    Approval(native_task::Task<Result<Mutation, BrowserError>>),
    Project(native_task::Task<Result<Receipt, BrowserError>>, Receipt),
}
type Flow = shared::Sequence<Work, Task, Receipt, BrowserError>;
/// A Post-quantum proposal's approval or decline: the coordinator's own P2MR path
/// (`crate::wallet::session::p2mr_wallet`), on a review that names the proposal and holds
/// no BDK review. The BDK flow does not run.
enum P2mr {
    /// A BDK review: the BDK flow runs.
    No,
    /// Not started yet.
    Ready(Txid),
    Running(native_task::Task<Result<Receipt, BrowserError>>),
}
pub(super) struct Job {
    p2mr: P2mr,
    stop: StopOnDrop,
    flow: Flow,
    source: Arc<Source>,
    pub(super) active: Box<Active>,
    completed: Option<Receipt>,

    approval_receipt: Option<signing::Completion>,
    pub(super) started: Instant,
    pub(super) delivery_deadline: NativeDeadline,
    pub(super) now: u64,
}
impl Job {
    pub(super) fn new(session: &BrowserTableSession, active: Box<Active>, now: u64) -> Self {
        let started = Instant::now();
        let native_start = roundtable::elapsed::Instant::now();
        let phase_deadline = native_start
            .and_then(|start| NativeDeadline::from_start(start, Duration::from_secs(6)))
            .unwrap_or_else(|_| NativeDeadline::expired())
            .intersect(active.ready.work_deadline);
        let delivery_deadline = native_start
            .and_then(|start| NativeDeadline::from_start(start, Duration::from_secs(12)))
            .unwrap_or_else(|_| NativeDeadline::expired())
            .intersect(active.ready.work_deadline);
        let log = match &active.ready.command {
            AppCommand::Approve { endpoint, .. } => active
                .log
                .operation("payment.approve")
                .with_endpoint(endpoint),
            _ => active.log.clone(),
        };
        let work = match &active.ready.command {
            AppCommand::Approve { .. } | AppCommand::Resume { .. } => {
                Work::Capture(signing::Request::capture(&active.ready).map(Arc::new))
            }
            _ => Work::Mutate(Action::capture(&active.ready)),
        };
        if matches!(active.ready.command, AppCommand::Approve { .. }) {
            bitcoin_event(
                &log,
                "payment.approve",
                "started",
                active.ready.review.as_ref().map(|r| r.facts.txid.as_str()),
                "Checking and saving payment approval",
                || serde_json::json!({}),
            );
        }
        let stop = StopOnDrop(Arc::new(AtomicBool::new(false)));
        let source = Arc::new(Source {
            commands: session.command_outcomes.clone(),
            state: session.inner.clone(),
            token: active.ready.restricted_token(stop.0.clone()),
            deadline: active.ready.work_deadline,
            recorded: active.ready.reservation.recorded(),
            started,
            phase_deadline,
            log,
            now,
        });
        let flow = Flow::new(active.ready.saved_owner(), active.ready.work_bound(), work);
        let p2mr = match active
            .ready
            .review
            .as_ref()
            .and_then(|review| review.review.post_quantum())
        {
            Some(txid) => P2mr::Ready(txid),
            None => P2mr::No,
        };
        Self {
            p2mr,
            stop,
            flow,
            source,
            active,
            completed: None,

            approval_receipt: None,
            started,
            delivery_deadline,
            now,
        }
    }

    fn collect_approval_receipt(&mut self) {
        if self.completed.is_none() {
            self.completed = self
                .approval_receipt
                .as_ref()
                .and_then(signing::Completion::saved);
        }
    }
    /// A Post-quantum proposal's approval or decline: `None` for a BDK review.
    fn poll_p2mr(
        &mut self,
        session: &BrowserTableSession,
    ) -> Option<Poll<Result<Receipt, BrowserError>>> {
        let txid = match &mut self.p2mr {
            P2mr::No => return None,
            P2mr::Running(task) => {
                return Some(match task.poll() {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(result) => Poll::Ready(result.and_then(|result| result)),
                })
            }
            P2mr::Ready(txid) => *txid,
        };
        if let Err(error) = self.active.ready.current(session) {
            return Some(Poll::Ready(Err(error)));
        }
        // Admission opened the journal: service its readiness before the worker marks the
        // command invoked, as the BDK mutation does.
        match try_guard(&self.source.commands) {
            Ok(Some(mut holder)) => match holder
                .advance(&self.source.state)
                .and_then(|_| holder.ready().map(|_| ()))
            {
                Ok(()) => {}
                Err(BrowserError::Execution {
                    status: crate::wallet::BrowserExecutionStatus::Deferred,
                    ..
                }) => return Some(Poll::Pending),
                Err(error) => return Some(Poll::Ready(Err(error))),
            },
            Ok(None) => return Some(Poll::Pending),
            Err(error) => return Some(Poll::Ready(Err(error))),
        }
        let context = crate::wallet::session::relay_delivery::Context::capture(session);
        let source = self.source.clone();
        let command = self.active.ready.command.clone();
        let task = native_task::Task::spawn("p2mr-proposal-command", move || {
            source.current()?;
            match command {
                AppCommand::Approve {
                    endpoint,
                    acknowledgement,
                } => {
                    crate::wallet::validate_electrum_endpoint(&endpoint)?;
                    let released = context.p2mr_approve(
                        &endpoint,
                        txid,
                        acknowledgement.as_deref(),
                        source.recorded,
                        &source.token,
                        source.deadline,
                        source.now,
                    )?;
                    Ok(Receipt {
                        txid,
                        deliver: false,
                        approval: true,
                        // The signing exchange continues in the background turns.
                        refresh_pending: !released,
                    })
                }
                AppCommand::Decline => {
                    context.p2mr_decline(txid, source.recorded, &source.token, source.now)?;
                    Ok(Receipt {
                        txid,
                        deliver: false,
                        approval: false,
                        refresh_pending: true,
                    })
                }
                _ => Err(invalid(
                    "this command does not apply to a Post-quantum proposal",
                )),
            }
        });
        match task {
            Ok(task) => {
                self.p2mr = P2mr::Running(task);
                Some(Poll::Pending)
            }
            Err(BrowserError::Execution {
                status: crate::wallet::BrowserExecutionStatus::Limited,
                ..
            }) => Some(Poll::Pending),
            Err(error) => Some(Poll::Ready(Err(error))),
        }
    }
    pub(super) fn poll(
        &mut self,
        session: &BrowserTableSession,
    ) -> Poll<Result<Receipt, BrowserError>> {
        let result = match self.poll_p2mr(session) {
            Some(result) => result,
            None => {
                self.collect_approval_receipt();
                let result = self.flow.poll(&mut Adapter {
                    session,
                    active: &self.active,
                    source: &self.source,
                    stop: &self.stop.0,
                    completed: &mut self.completed,

                    approval_receipt: &mut self.approval_receipt,
                });

                self.collect_approval_receipt();
                result
            }
        };
        match result {
            Poll::Pending => Poll::Pending,
            Poll::Ready(result) => {
                self.active.ready.matches(session)?;
                // This fallback contains only the proven action result. It can
                // settle the command, never start another protocol mutation.
                let completed = self.completed.take();
                let result = match (result, completed) {
                    (Ok(receipt), _) | (Err(_), Some(receipt)) => Ok(receipt),
                    (Err(error), None) => Err(error),
                };
                if matches!(self.active.ready.command, AppCommand::Decline) {
                    if let Err(error) = &result {
                        record_bitcoin_failure(
                            &self.source.log,
                            "payment.decline",
                            self.active
                                .ready
                                .review
                                .as_ref()
                                .map(|r| r.facts.txid.as_str()),
                            self.started,
                            error,
                        );
                    }
                }
                if matches!(self.active.ready.command, AppCommand::Approve { .. }) {
                    #[cfg(debug_assertions)]
                    if std::env::var_os("MDK_TALLY_TRACE").is_some() {
                        if let Err(error) = &result {
                            eprintln!("Tally approval command refusal: elapsed_ms={} phase_expired={} request_expired={} fields={}",
                                elapsed_millis(self.started), self.source.phase_deadline.remaining().is_err(),
                                self.source.deadline.remaining().is_err(), bitcoin_failure_fields(error));
                        }
                    }
                    match &result {
                        Ok(receipt) => bitcoin_event(
                            &self.source.log,
                            "payment.approve",
                            "completed",
                            Some(&receipt.txid.to_string()),
                            "Payment approval saved",
                            || {
                                serde_json::json!({"elapsed_ms":elapsed_millis(self.started), "persisted":true,
                                "approval_saved":true, "refresh_pending":receipt.refresh_pending})
                            },
                        ),
                        Err(error) => record_bitcoin_failure(
                            &self.source.log,
                            "payment.approve",
                            self.active
                                .ready
                                .review
                                .as_ref()
                                .map(|r| r.facts.txid.as_str()),
                            self.started,
                            error,
                        ),
                    }
                }
                Poll::Ready(result)
            }
        }
    }
}
struct Adapter<'a> {
    session: &'a BrowserTableSession,
    active: &'a Active,
    source: &'a Arc<Source>,
    stop: &'a Arc<AtomicBool>,
    completed: &'a mut Option<Receipt>,

    approval_receipt: &'a mut Option<signing::Completion>,
}
impl Adapter<'_> {
    fn mutation_next(
        &mut self,
        mutation: Mutation,
    ) -> Result<shared::Next<Work, Receipt>, BrowserError> {
        match mutation {
            Mutation::AwaitApproval(pending) => {
                if self.approval_receipt.is_none() {
                    *self.approval_receipt = pending.completion.clone();
                }
                if let Some(receipt) = pending.completed() {
                    self.mutation_next(Mutation::Complete(receipt))
                } else {
                    Ok(shared::Next::Work(Work::Approval(pending)))
                }
            }
            Mutation::Complete(receipt) => {
                *self.completed = Some(receipt);
                Ok(if receipt.deliver {
                    shared::Next::Work(Work::Project(receipt))
                } else {
                    shared::Next::Output(receipt)
                })
            }
            // Dispatch checks the same journal and capacity, and the same phase
            // bound, before the action runs again.
            Mutation::NotYet(action) => Ok(shared::Next::Work(Work::Mutate(Ok(action)))),
        }
    }
}
impl shared::Host for Adapter<'_> {
    type Work = Work;
    type Task = Task;
    type Output = Receipt;
    type Value = Receipt;
    type Error = BrowserError;
    fn current(&mut self) -> Result<shared::Current, BrowserError> {
        let current = self.active.ready.current(self.session)?;
        // Capacity/lock waits must observe the acquisition limit without
        // needing a worker first. Proven completion is independent of that
        // preflight permission; its optional projection uses the work bound.
        if self.completed.is_none()
            && matches!(
                self.active.ready.command,
                AppCommand::Approve { .. } | AppCommand::Resume { .. }
            )
        {
            self.source.phase_current()?;
        }
        Ok(current)
    }
    fn refusal(reason: shared::Refusal) -> BrowserError {
        refusal(reason)
    }
    fn terminal(error: BrowserError) -> BrowserError {
        error
    }
    fn stop(&mut self) {
        self.stop.store(true, Ordering::Release);
    }
    fn dispatch(&mut self, work: Work) -> Result<shared::Dispatch<Work, Task>, BrowserError> {
        let source = self.source.clone();
        Ok(match work {
            Work::Capture(request) => {
                let request = request?;
                let retained = request.clone();
                match native_task::Task::spawn("command-signing-capture", move || {
                    source.capture(retained)
                }) {
                    Ok(task) => shared::Dispatch::Started(Task::Capture(task)),
                    Err(BrowserError::Execution {
                        status: crate::wallet::BrowserExecutionStatus::Limited,
                        ..
                    }) => shared::Dispatch::Pending(Work::Capture(Ok(request))),
                    Err(error) => return Err(error),
                }
            }
            Work::Acquire(captured) => {
                source.phase_current()?;

                {
                    let Some(mut backend) = try_guard(&self.session.backend)? else {
                        return Ok(shared::Dispatch::Pending(Work::Acquire(captured)));
                    };
                    let _configure = source.token.begin()?;
                    if backend
                        .tally_endpoint
                        .as_ref()
                        .is_none_or(|(network, endpoint)| {
                            *network != captured.network || *endpoint != captured.request.endpoint
                        })
                    {
                        backend.tally_endpoint =
                            Some((captured.network, captured.request.endpoint.clone()));
                        backend.tally_retry_at = None;
                    }
                }
                let retained = captured.clone();
                match native_task::Task::spawn("command-signing-chain", move || {
                    source.acquire(retained)
                }) {
                    Ok(task) => shared::Dispatch::Started(Task::Acquire(task)),
                    Err(BrowserError::Execution {
                        status: crate::wallet::BrowserExecutionStatus::Limited,
                        ..
                    }) => shared::Dispatch::Pending(Work::Acquire(captured)),
                    Err(error) => return Err(error),
                }
            }
            Work::Mutate(action) => {
                let action = action?;
                // Admission already opened the journal. Service its existing
                // readiness before reserving a dependent mutation worker.
                let ready = if let Some(mut holder) = try_guard(&source.commands)? {
                    match holder
                        .advance(&source.state)
                        .and_then(|_| holder.ready().map(|_| ()))
                    {
                        Ok(()) => true,
                        Err(BrowserError::Execution {
                            status: crate::wallet::BrowserExecutionStatus::Deferred,
                            ..
                        }) => false,
                        Err(error) => return Err(error),
                    }
                } else {
                    false
                };
                if !ready {
                    return Ok(shared::Dispatch::Pending(Work::Mutate(Ok(action))));
                }
                let worker = match native_task::Reserved::new("command-protocol-mutation") {
                    Ok(worker) => worker,
                    Err(BrowserError::Execution {
                        status: crate::wallet::BrowserExecutionStatus::Limited,
                        ..
                    }) => return Ok(shared::Dispatch::Pending(Work::Mutate(Ok(action)))),
                    Err(error) => return Err(error),
                };
                shared::Dispatch::Started(Task::Mutate(
                    worker.start(move || source.mutate(action))?,
                ))
            }

            Work::Approval(pending) => {
                let worker = match native_task::Reserved::new("command-approval-completion") {
                    Ok(worker) => worker,
                    Err(BrowserError::Execution {
                        status: crate::wallet::BrowserExecutionStatus::Limited,
                        ..
                    }) => {
                        return Ok(shared::Dispatch::Pending(Work::Approval(pending)));
                    }
                    Err(error) => return Err(error),
                };
                shared::Dispatch::Started(Task::Approval(
                    worker.start(move || source.approval_step(pending))?,
                ))
            }
            Work::Project(receipt) => {
                match native_task::Task::spawn("command-protocol-projection", move || {
                    source.project(receipt)
                }) {
                    Ok(task) => shared::Dispatch::Started(Task::Project(task, receipt)),
                    Err(BrowserError::Execution {
                        status: crate::wallet::BrowserExecutionStatus::Limited,
                        ..
                    }) => shared::Dispatch::Pending(Work::Project(receipt)),
                    Err(error) => return Err(error),
                }
            }
        })
    }
    fn poll_task(
        &mut self,
        task: &mut Task,
        _: bool,
    ) -> shared::TaskPoll<Work, Receipt, BrowserError> {
        match task {
            Task::Capture(task) => task.poll().map(|result| {
                Ok(shared::Next::Work(match result?? {
                    signing::Capture::Captured(captured) => Work::Acquire(captured),
                    signing::Capture::NotYet(request) => Work::Capture(Ok(request)),
                }))
            }),
            Task::Acquire(task) => task.poll().map(|result| {
                Ok(shared::Next::Work(Work::Mutate(Ok(Action::Signing(
                    Box::new(result??),
                )))))
            }),
            Task::Mutate(task) => task.poll().map(|result| self.mutation_next(result??)),

            Task::Approval(task) => task.poll().map(|result| self.mutation_next(result??)),
            Task::Project(task, receipt) => task.poll().map(|result| {
                let result = result.and_then(|result| result).unwrap_or(*receipt);
                *self.completed = Some(result);
                Ok(shared::Next::Output(result))
            }),
        }
    }
    fn can_deliver(&mut self, _: &Receipt) -> Poll<Result<(), BrowserError>> {
        Poll::Ready(Ok(()))
    }
    fn finish(output: Receipt) -> Receipt {
        output
    }
}
