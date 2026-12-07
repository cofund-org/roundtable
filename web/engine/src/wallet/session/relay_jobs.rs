//! Application relay turns retain their original authority and work budget.
//! The native worker accounts the invoked turn before returning. Its durable
//! sub-effects remain owned by the original Member, including after handle drop.
use super::*;
use crate::wallet::{
    native_task,
    network_runtime::{ExecutionError, ExecutionToken},
};
use roundtable::elapsed::Deadline as NativeDeadline;
use roundtable::runtime::{stages, time, SharedClock};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    task::Poll,
};

pub use roundtable::app::network::RelayOperation as BrowserTableRelayOperation;

struct Gate {
    canceled: AtomicBool,
    clock: SharedClock,
    origin: time::Moment,
    epoch: u64,
    admission: Arc<relay_delivery::Admission>,
}
impl Gate {
    fn moment(&self) -> Result<time::Moment, ExecutionError> {
        let now = self
            .clock
            .sample()
            .map_err(|_| ExecutionError::Canceled)?
            .monotonic;
        now.elapsed_since(self.origin)
            .map_err(|_| ExecutionError::Canceled)?;
        Ok(now)
    }
    fn check(&self) -> Result<(), ExecutionError> {
        if self.canceled.load(Ordering::Acquire)
            || self.epoch != crate::wallet::electrum_transport::network_epoch()
        {
            return Err(ExecutionError::Canceled);
        }
        self.moment()?;
        self.admission.check().map_err(|_| ExecutionError::Canceled)
    }
    fn retire(&self) {
        self.canceled.store(true, Ordering::Release);
    }
    fn cancel(&self) {
        self.retire();
        self.admission.revoke();
    }
}
type Work = relay_delivery::SigningWork;
type Step = stages::Next<Work, BrowserTableSnapshot>;

struct Source {
    context: relay_delivery::Context,
    owner: ExecutionToken,
    operation: ExecutionToken,
    gate: Arc<Gate>,
    mode: BrowserTableRelayOperation,
    bound: time::Deadline,
    end: NativeDeadline,
    closing_budget: Option<Arc<crate::wallet::BrowserElapsedBudget>>,
    started: Instant,
    now: u64,
    log: developer_log::DeveloperLogContext,
    /// The last projection of a drain that stopped because this thread cannot
    /// wait, while the job's next stage is still to run.
    unfinished: Mutex<Option<BrowserTableSnapshot>>,
}
impl Source {
    fn current(&self) -> Result<stages::Current, BrowserError> {
        self.operation.check()?;
        Ok(stages::Current {
            owner: self.owner.portable_owner()?,
            now: self.gate.moment()?,
        })
    }
    fn work_current(&self) -> Result<(), BrowserError> {
        if self
            .closing_budget
            .as_ref()
            .is_some_and(|budget| budget.is_expired())
        {
            return Err(ExecutionError::Deadline.into());
        }
        let current = self.current()?;
        self.bound
            .check(current.now)
            .map_err(|_| ExecutionError::Deadline)?;
        if self.end.remaining().is_err() {
            return Err(ExecutionError::Deadline.into());
        }
        Ok(())
    }
    fn run(&self, work: Work) -> Result<Step, BrowserError> {
        self.current()?;
        if work.is_some() && !matches!(self.mode, BrowserTableRelayOperation::ContinueSigning) {
            return Err(invalid("only signing jobs retain a component"));
        }
        let result = match &self.mode {
            BrowserTableRelayOperation::Deliver { budget_ms: 0, .. } => {
                // Same projection as the compatibility zero-budget call; no relay drive.
                let mut state =
                    relay_delivery::try_state(&self.context.inner, "relay snapshot is busy")?;
                self.current()?;
                state.snapshot().map(stages::Next::Output)
            }
            mode => {
                // A drain that could not wait goes on here, as the next stage
                // of the same job. Its budget is the original one: once that is
                // spent the job returns the last projection, as the drain does
                // natively, and losing the original owner still withholds it.
                let unfinished = self
                    .unfinished
                    .lock()
                    .map_err(|_| invalid("relay operation requires reopening"))?
                    .take();
                match (self.work_current(), unfinished) {
                    (Ok(()), _) => {}
                    (
                        Err(BrowserError::Execution {
                            status: crate::wallet::BrowserExecutionStatus::Deadline,
                            ..
                        }),
                        Some(snapshot),
                    ) => {
                        self.current()?;
                        return Ok(stages::Next::Output(snapshot));
                    }
                    (Err(error), _) => return Err(error),
                }
                let now = self.now.saturating_add(self.started.elapsed().as_secs());
                match mode {
                    BrowserTableRelayOperation::Drive
                    | BrowserTableRelayOperation::ContinueSigning
                    | BrowserTableRelayOperation::ContinuePublicInbox => {
                        let end = self.end;
                        let token = self.operation.restricted(move || {
                            if end.remaining().is_err() {
                                Err(ExecutionError::Deadline)
                            } else {
                                Ok(())
                            }
                        });
                        if matches!(mode, BrowserTableRelayOperation::ContinueSigning) {
                            self.context.continue_signing_captured(
                                now,
                                self.end,
                                &self.owner,
                                &token,
                                work,
                            )
                        } else if matches!(mode, BrowserTableRelayOperation::ContinuePublicInbox) {
                            self.context
                                .continue_public_inbox_captured(now, self.end, &self.owner, &token)
                                .map(stages::Next::Output)
                        } else {
                            self.context
                                .drive_captured(now, &self.log, self.end, &self.owner, &token)
                                .map(stages::Next::Output)
                        }
                    }
                    BrowserTableRelayOperation::Deliver {
                        electrum_endpoint, ..
                    } => self
                        .context
                        .deliver_stage(
                            self.end,
                            electrum_endpoint.as_deref(),
                            now,
                            &self.owner,
                            &self.operation,
                        )
                        .and_then(|(snapshot, could_not_wait)| {
                            if !could_not_wait {
                                return Ok(stages::Next::Output(snapshot));
                            }
                            *self
                                .unfinished
                                .lock()
                                .map_err(|_| invalid("relay operation requires reopening"))? =
                                Some(snapshot);
                            Ok(stages::Next::Work(None))
                        }),
                }
            }
        };

        result
    }
}
struct Host {
    source: Arc<Source>,
}
impl stages::Host for Host {
    type Work = Work;
    type Task = native_task::Task<Result<Step, BrowserError>>;
    type Output = BrowserTableSnapshot;
    type Value = BrowserTableSnapshot;
    type Error = BrowserError;
    fn current(&mut self) -> Result<stages::Current, BrowserError> {
        self.source.current()
    }
    fn refusal(reason: stages::Refusal) -> BrowserError {
        match reason {
            stages::Refusal::Owner => ExecutionError::Canceled.into(),
            stages::Refusal::Time(_) => ExecutionError::Deadline.into(),
            stages::Refusal::Consumed => invalid("relay operation already consumed"),
        }
    }
    fn terminal(error: BrowserError) -> BrowserError {
        error
    }
    fn stop(&mut self) {
        self.source.gate.cancel();
    }
    fn dispatch(&mut self, work: Work) -> Result<stages::Dispatch<Work, Self::Task>, BrowserError> {
        // The stage after a drain that could not wait decides for itself: a
        // spent budget there returns the drain's last projection.
        let unfinished = self
            .source
            .unfinished
            .lock()
            .is_ok_and(|held| held.is_some());
        if !unfinished
            && !matches!(
                self.source.mode,
                BrowserTableRelayOperation::Deliver { budget_ms: 0, .. }
            )
        {
            self.source.work_current()?;
        }

        if work.is_some() && !self.source.context.signing_resume_available()? {
            return Ok(stages::Dispatch::Pending(work));
        }
        let source = self.source.clone();
        // Ordinary work must not occupy the separately reserved pool needed by
        // Member persistence completion. The task itself owns any invoked turn.
        Ok(
            match native_task::Task::spawn("application-relay-turn", move || source.run(work)) {
                Ok(task) => stages::Dispatch::Started(task),
                Err(BrowserError::Execution {
                    status: crate::wallet::BrowserExecutionStatus::Limited,
                    ..
                }) => stages::Dispatch::Pending(work),
                Err(error) => return Err(error),
            },
        )
    }
    fn poll_task(
        &mut self,
        task: &mut Self::Task,
        _: bool,
    ) -> stages::TaskPoll<Work, Self::Output, BrowserError> {
        task.poll().map(|result| result.and_then(|r| r))
    }
    fn can_deliver(&mut self, _: &Self::Output) -> Poll<Result<(), BrowserError>> {
        Poll::Ready(self.source.current().map(|_| ()))
    }
    fn finish(value: Self::Output) -> Self::Value {
        value
    }
}
struct Job {
    flow: stages::Sequence<Work, <Host as stages::Host>::Task, BrowserTableSnapshot, BrowserError>,
    host: Host,
}

pub struct BrowserTableRelayJob {
    inner: Mutex<Option<Job>>,
    source: Arc<Source>,
    finished: AtomicBool,
}

impl BrowserTableRelayJob {
    pub fn new(
        session: Arc<BrowserTableSession>,
        operation: BrowserTableRelayOperation,
        now: u64,
        context: Option<BrowserTableOperationContext>,
    ) -> Result<Arc<Self>, BrowserError> {
        Self::build(session, operation, now, context, None)
    }
}

impl BrowserTableRelayJob {
    fn build(
        session: Arc<BrowserTableSession>,
        operation: BrowserTableRelayOperation,
        now: u64,
        context: Option<BrowserTableOperationContext>,
        closing_budget: Option<Arc<crate::wallet::BrowserElapsedBudget>>,
    ) -> Result<Arc<Self>, BrowserError> {
        let started = Instant::now();
        let native_start =
            roundtable::elapsed::Instant::now().map_err(|_| ExecutionError::Deadline)?;
        let owner = session.execution.capture()?;
        if let BrowserTableRelayOperation::Deliver {
            electrum_endpoint: Some(endpoint),
            ..
        } = &operation
        {
            crate::wallet::validate_electrum_endpoint(endpoint)?;
        }
        let budget = Duration::from_millis(operation.work_budget_ms());
        let end = NativeDeadline::from_start(native_start, budget)
            .map_err(|_| ExecutionError::Deadline)?;
        let end = owner.deadline().map_or(end, |d| d.intersect(end));
        let end = match &closing_budget {
            Some(original) => {
                end.intersect(original.deadline().map_err(|_| ExecutionError::Deadline)?)
            }
            None => end,
        };
        let clock = SharedClock::new().map_err(|_| ExecutionError::Canceled)?;
        let origin = clock
            .sample()
            .map_err(|_| ExecutionError::Canceled)?
            .monotonic;
        let bound = time::Deadline::after(origin, end.remaining().unwrap_or_default())
            .map_err(|_| ExecutionError::Deadline)?;
        let mut native = relay_delivery::Context::capture(&session);
        let admission = native.retain_relay(&owner)?;
        let gate = Arc::new(Gate {
            canceled: AtomicBool::new(false),
            clock,
            origin,
            epoch: crate::wallet::electrum_transport::network_epoch(),
            admission,
        });
        let condition = gate.clone();
        let original_clock = closing_budget.clone();
        let token = owner.restricted(move || {
            condition.check()?;
            if let Some(original) = &original_clock {
                original
                    .check_clock()
                    .map_err(|_| ExecutionError::Deadline)?;
            }
            Ok(())
        });
        let log = session.developer_log();
        let log = context
            .as_ref()
            .map_or(log.clone(), |c| log.with_operation(c));
        // The optional drain budget forbids new work but permits returning the
        // last captured projection after that budget. Original owner deadlines,
        // revocation and clock validity still gate delivery; no budget is renewed.
        let flow = stages::Sequence::without_deadline(owner.portable_owner()?, None);
        let source = Arc::new(Source {
            context: native,
            owner,
            operation: token,
            gate,
            mode: operation,
            bound,
            end,
            closing_budget,
            started,
            now,
            log,
            unfinished: Mutex::new(None),
        });
        Ok(Arc::new(Self {
            inner: Mutex::new(Some(Job {
                flow,
                host: Host {
                    source: source.clone(),
                },
            })),
            source,
            finished: AtomicBool::new(false),
        }))
    }
}

impl BrowserTableRelayJob {
    pub fn poll(&self) -> Result<Option<BrowserTableSnapshot>, BrowserError> {
        let mut inner = match self.inner.try_lock() {
            Ok(inner) => inner,
            Err(std::sync::TryLockError::WouldBlock) => return Ok(None),
            Err(std::sync::TryLockError::Poisoned(_)) => {
                self.cancel();
                return Err(invalid("relay operation requires reopening"));
            }
        };
        let job = inner
            .as_mut()
            .ok_or_else(|| invalid("relay operation already consumed"))?;
        let running = job.flow.stage() == stages::Stage::Running;
        let mut result = job.flow.poll(&mut job.host);
        if running && result.is_pending() && job.flow.stage() == stages::Stage::Delivering {
            // The worker has already accounted its work. Deliver only this
            // completed snapshot through the original sequence's full checks;
            // never dispatch a successor or poll a waiting delivery twice.

            result = job.flow.poll(&mut job.host);
        }

        if running
            && result.is_pending()
            && matches!(
                self.source.mode,
                BrowserTableRelayOperation::ContinueSigning
            )
            && job.flow.queued().is_some_and(|work| work.is_some())
        {
            // A completed slice returned this same captured component. Take
            // at most one bounded dispatch step through the original sequence,
            // work deadline and readiness/capacity checks. Never poll the new
            // worker here, select another component, or renew its authority.

            result = job.flow.poll(&mut job.host);
        }
        match result {
            Poll::Pending => Ok(None),
            Poll::Ready(result) => {
                if let Err(error) = &result {
                    let operation = match self.source.mode {
                        BrowserTableRelayOperation::Drive => "relay.drive",
                        BrowserTableRelayOperation::Deliver { .. } => "relay.deliver",
                        BrowserTableRelayOperation::ContinueSigning => "relay.continue-signing",
                        BrowserTableRelayOperation::ContinuePublicInbox => {
                            "relay.continue-public-inbox"
                        }
                    };
                    if let BrowserError::Protocol { details } = error {
                        self.source.log.member_refusal(operation, details);
                    }
                    if std::env::var_os("MDK_TALLY_TRACE").is_some() {
                        eprintln!(
                            "RoundTable relay refusal mode={} fields={}",
                            operation.trim_start_matches("relay."),
                            bitcoin_failure_fields(error)
                        );
                    }
                }
                match &result {
                    Err(BrowserError::Execution {
                        status: crate::wallet::BrowserExecutionStatus::Deferred,
                        ..
                    }) => {
                        // Contention/pending storage ends this exact operation,
                        // not the still-current session's transport lifetime.
                        // Its token (and any chain sample bound to it) retires;
                        // existing Tally reads/publication retain their owner.
                        // This never retries the turn or revives its result.
                        self.source.gate.retire();
                    }
                    Err(_) => self.source.gate.cancel(),
                    Ok(_) => {}
                }
                inner.take();
                self.finished.store(true, Ordering::Release);
                result.map(Some)
            }
        }
    }
    pub fn cancel(&self) {
        if !self.is_finished() {
            self.source.gate.cancel();
        }
    }
    pub fn is_finished(&self) -> bool {
        self.finished.load(Ordering::Acquire)
    }
}
impl Drop for BrowserTableRelayJob {
    fn drop(&mut self) {
        self.cancel();
    }
}
