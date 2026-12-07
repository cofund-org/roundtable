//! Accepted installation retains one decision, target, custody and original
//! admission across observation turns. The no-network JOIN/decision commit is
//! one native invocation under the original journal and review reduction gates.
use super::*;
use crate::wallet::{
    native_task,
    network_runtime::{ExecutionError, ExecutionToken, InterruptRegistration},
    BrowserExecutionHandle,
};
use roundtable::elapsed::Deadline as NativeDeadline;
use roundtable::{
    runtime::{
        stages::{self, Dispatch, Next},
        time, SharedClock,
    },
    socket::hub::Authority,
};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    task::Poll,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BrowserTablePendingAcceptanceDetails {
    pub pending: BrowserTablePendingAcceptance,
}

pub enum BrowserTableInvitationInstallationResult {
    Pending {
        pending: Option<BrowserTablePendingAcceptanceDetails>,
    },
    Installed {
        session: Arc<BrowserTableSession>,
    },
}
type Output = BrowserTableInvitationInstallationResult;
// Public pending facts use the shared type. The installed session stays an
// original native capability and follows the existing late-disposal path.
enum Retained {
    Pending {
        pending: Option<roundtable::app::invitation::PendingAcceptanceDetails>,
    },
    Installed {
        session: Arc<BrowserTableSession>,
    },
}
struct Input {
    id: String,
    home: PathBuf,
    custody: Option<Custody>,
}
enum Work {
    Pending,
    Capture(Input),
    Observe(Input, Record),
    Commit(Input, Record, AcceptedObservation),
}
pub(super) struct Source {
    decisions: Arc<BrowserTableInvitationDecisions>,
    token: ExecutionToken,
    authority: Option<Authority>,
    _interrupt: Option<InterruptRegistration>,
    active: Arc<AtomicBool>,
    stopped: Arc<AtomicBool>,
    clock: SharedClock,
    bound: time::Deadline,
    end: NativeDeadline,
    now: u64,
}
fn refused() -> BrowserError {
    BrowserError::Execution {
        status: crate::wallet::BrowserExecutionStatus::NeedsReconcile,
        details: "accepted invitation requires recovery through its original installation".into(),
    }
}
fn deferred(error: &BrowserError) -> bool {
    matches!(
        error,
        BrowserError::Execution {
            status: crate::wallet::BrowserExecutionStatus::Deferred,
            ..
        }
    )
}
impl Source {
    fn cancel(&self) {
        self.stopped.store(true, Ordering::Release);
        if let Some(authority) = &self.authority {
            authority.revoke();
        }
    }
    fn current(&self) -> Result<stages::Current, BrowserError> {
        let now = self.clock.sample().map_err(|_| refused())?.monotonic;
        self.bound.check(now).map_err(|_| refused())?;
        self.token.check()?;
        if self.authority.as_ref().is_some_and(|a| !a.is_current()) {
            return Err(ExecutionError::Canceled.into());
        }
        Ok(stages::Current {
            owner: self.token.portable_owner()?,
            now,
        })
    }
    fn run(&self, work: Work) -> Result<Next<Work, Retained>, BrowserError> {
        self.current()?;
        match work {
            Work::Pending | Work::Capture(_) => {
                let mut state = match self.decisions.inner.try_lock() {
                    Ok(state) => state,
                    Err(std::sync::TryLockError::WouldBlock) => return Ok(Next::Work(work)),
                    Err(std::sync::TryLockError::Poisoned(_)) => return Err(refused()),
                };
                state.require_store()?;
                self.current()?;
                let _admission = self.token.begin()?;
                match work {
                    Work::Pending => {
                        let pending =
                            BrowserTableInvitationDecisions::pending_acceptance_locked(&state)?
                                .map(|pending| BrowserTablePendingAcceptanceDetails { pending });
                        Ok(Next::Output(Retained::Pending {
                            pending: pending.map(Into::into),
                        }))
                    }
                    Work::Capture(input) => {
                        let initial = state
                            .records
                            .get(&input.id)
                            .filter(|r| {
                                r.decision == BrowserTableInvitationDecision::AcceptedPending
                            })
                            .cloned()
                            .ok_or_else(|| {
                                invalid("the original accepted invitation is no longer pending")
                            })?;
                        // A refusal remains part of this exact decision's recovery;
                        // do not select another pending record or installation.
                        Ok(Next::Work(Work::Observe(input, initial)))
                    }
                    _ => unreachable!(),
                }
            }
            Work::Observe(input, initial) => {
                self.current()?;
                let log = self
                    .decisions
                    .developer_log()
                    .with_table(Some(hex(&initial.context.wallet_id)));
                let _scope = log.nostr_scope();
                match self.decisions.observe_before_install_captured(
                    &input.id,
                    &initial,
                    input.home.to_str().ok_or_else(refused)?,
                    &self.token,
                    self.authority.clone().ok_or_else(refused)?,
                    Some(self.end),
                    self.now,
                ) {
                    Err(error) if deferred(&error) => Ok(Next::Work(Work::Observe(input, initial))),
                    Err(error) => Err(error),
                    // Admitted public refusal is retained before independently
                    // checking permission for a local receipt/JOIN. Do not put
                    // that completion in a cancel-discardable Next::Work.
                    Ok(observed) => self.commit(input, initial, observed),
                }
            }
            Work::Commit(input, initial, observed) => self.commit(input, initial, observed),
        }
    }
    fn commit(
        &self,
        mut input: Input,
        initial: Record,
        observed: AcceptedObservation,
    ) -> Result<Next<Work, Retained>, BrowserError> {
        let log = self
            .decisions
            .developer_log()
            .with_table(Some(hex(&initial.context.wallet_id)));
        let _scope = log.nostr_scope();
        let target = input.home.to_str().ok_or_else(refused)?.to_owned();
        let custody = || input.custody.take().ok_or_else(refused);
        let result = self.decisions.complete_negotiated_observed(
            input.id.clone(),
            &initial,
            observed.clone(),
            target,
            custody,
            self.now,
            &self.token,
            log,
            Some(self),
        );
        match result {
            // Only review reduction contention precedes every effect/custody
            // consume. This is a retained stage, never a new installation call.
            Err(error) if deferred(&error) && input.custody.is_some() => {
                Ok(Next::Work(Work::Commit(input, initial, observed)))
            }
            Err(error) => Err(error),
            Ok(session) => {
                // An abandoned handle has no poller to dispose its late output.
                // Release a known-undeliverable session inside this worker,
                // before its completion slot is released. Durable installation
                // is already recorded and remains available to cold recovery.
                self.current()?;
                Ok(Next::Output(Retained::Installed { session }))
            }
        }
    }
}
struct Host {
    source: Arc<Source>,
}
impl stages::Host for Host {
    type Work = Work;
    type Task = native_task::Task<Result<Next<Work, Retained>, BrowserError>>;
    type Output = Retained;
    type Value = Output;
    type Error = BrowserError;
    fn current(&mut self) -> Result<stages::Current, BrowserError> {
        self.source.current()
    }
    fn refusal(reason: stages::Refusal) -> BrowserError {
        match reason {
            stages::Refusal::Owner => ExecutionError::Canceled.into(),
            stages::Refusal::Time(_) => ExecutionError::Deadline.into(),
            stages::Refusal::Consumed => refused(),
        }
    }
    fn terminal(error: BrowserError) -> BrowserError {
        error
    }
    fn stop(&mut self) {
        self.source.cancel();
    }
    fn dispatch(&mut self, work: Work) -> Result<Dispatch<Work, Self::Task>, BrowserError> {
        let worker = match native_task::Reserved::new("invitation-install-step") {
            Ok(worker) => worker,
            Err(BrowserError::Execution {
                status: crate::wallet::BrowserExecutionStatus::Limited,
                ..
            }) => return Ok(Dispatch::Pending(work)),
            Err(error) => return Err(error),
        };
        let source = self.source.clone();
        Ok(Dispatch::Started(worker.start(move || source.run(work))?))
    }
    fn poll_task(
        &mut self,
        task: &mut Self::Task,
        _: bool,
    ) -> stages::TaskPoll<Work, Retained, BrowserError> {
        task.poll().map(|result| result.and_then(|r| r))
    }
    fn can_deliver(&mut self, _: &Retained) -> Poll<Result<(), BrowserError>> {
        Poll::Ready(self.source.current().map(|_| ()))
    }
    fn finish(output: Retained) -> Output {
        match output {
            Retained::Pending { pending } => Output::Pending {
                pending: pending.map(Into::into),
            },
            Retained::Installed { session } => Output::Installed { session },
        }
    }
}
struct Job {
    sequence: stages::Sequence<Work, <Host as stages::Host>::Task, Retained, BrowserError>,
    host: Host,
    terminal: bool,
}
impl Drop for Job {
    fn drop(&mut self) {
        if !self.terminal {
            self.host.source.cancel();
        }
    }
}

pub struct BrowserTableInvitationInstallationJob {
    inner: Mutex<Option<Job>>,
    source: Arc<Source>,
    finished: AtomicBool,
}
impl BrowserTableInvitationInstallationJob {
    fn begin(
        decisions: Arc<BrowserTableInvitationDecisions>,
        make: impl FnOnce() -> Result<Work, BrowserError>,
        installing: bool,
        now: u64,
        execution: Arc<BrowserExecutionHandle>,
    ) -> Result<Arc<Self>, BrowserError> {
        let request = execution.token();
        request.check()?;
        let (owner, authority) = if !installing {
            (request.clone(), None)
        } else {
            let owner = decisions.execution.capture()?;
            let authority = decisions.relay_execution.capture(&owner)?;
            (owner, Some(authority))
        };
        let end = [
            Some(
                NativeDeadline::after(Duration::from_secs(10))
                    .map_err(|_| crate::wallet::network_runtime::ExecutionError::Deadline)?,
            ),
            owner.deadline(),
            request.deadline(),
        ]
        .into_iter()
        .flatten()
        .reduce(NativeDeadline::intersect)
        .ok_or_else(refused)?;
        let clock = SharedClock::new().map_err(|_| refused())?;
        let sampled = clock.sample().map_err(|_| refused())?.monotonic;
        let bound = time::Deadline::after(sampled, end.remaining().ok().ok_or_else(refused)?)
            .map_err(|_| refused())?;
        let stopped = Arc::new(AtomicBool::new(false));
        let condition = stopped.clone();
        let clock_condition = clock.clone();
        let active = Arc::new(AtomicBool::new(true));
        let interrupt = authority.as_ref().map(|a| {
            let a = a.clone();
            let active = active.clone();
            request.add_interrupt(Arc::new(move || {
                if active.load(Ordering::Acquire) {
                    a.revoke();
                }
            }))
        });
        let authority_condition = authority.clone();
        let token = owner.restricted(move || {
            if condition.load(Ordering::Acquire) {
                return Err(ExecutionError::Canceled);
            }
            request.check()?;
            if authority_condition
                .as_ref()
                .is_some_and(|a| !a.is_current())
            {
                return Err(ExecutionError::Canceled);
            }
            let now = clock_condition
                .sample()
                .map_err(|_| ExecutionError::Canceled)?
                .monotonic;
            bound.check(now).map_err(|_| ExecutionError::Deadline)
        });
        let work = make()?;
        let sequence = stages::Sequence::new(token.portable_owner()?, bound, work);
        let source = Arc::new(Source {
            decisions,
            token,
            authority,
            _interrupt: interrupt,
            active,
            stopped,
            clock,
            bound,
            end,
            now,
        });
        Ok(Arc::new(Self {
            inner: Mutex::new(Some(Job {
                sequence,
                host: Host {
                    source: source.clone(),
                },
                terminal: false,
            })),
            source,
            finished: AtomicBool::new(false),
        }))
    }
}

impl BrowserTableInvitationInstallationJob {
    pub fn pending(
        decisions: Arc<BrowserTableInvitationDecisions>,
        execution: Arc<BrowserExecutionHandle>,
    ) -> Result<Arc<Self>, BrowserError> {
        Self::begin(decisions, || Ok(Work::Pending), false, 0, execution)
    }
    /// Consume bounded custody before returning; the original caller deadline
    /// precedes target inspection and every later worker/observation turn.

    pub fn new(
        decisions: Arc<BrowserTableInvitationDecisions>,
        decision_id: String,
        runtime_home: String,
        runtime_custody_fd: i32,
        now: u64,
        execution: Arc<BrowserExecutionHandle>,
    ) -> Result<Arc<Self>, BrowserError> {
        if decision_id.len() != 64
            || !decision_id
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err(invalid("invalid accepted decision identity"));
        }
        Self::begin(
            decisions,
            || {
                Ok(Work::Capture(Input {
                    id: format!("d-{decision_id}"),
                    home: private_home(&runtime_home)?,
                    custody: Some(Custody::from_fd(runtime_custody_fd)?),
                }))
            },
            true,
            now,
            execution,
        )
    }
    pub fn poll(&self) -> Result<Option<Output>, BrowserError> {
        let mut inner = match self.inner.try_lock() {
            Ok(inner) => inner,
            Err(std::sync::TryLockError::WouldBlock) => return Ok(None),
            Err(std::sync::TryLockError::Poisoned(_)) => {
                self.cancel();
                return Err(refused());
            }
        };
        let job = inner.as_mut().ok_or_else(refused)?;
        match job.sequence.poll(&mut job.host) {
            Poll::Pending => Ok(None),
            Poll::Ready(result) => {
                job.terminal = true;
                if result.is_err() {
                    self.source.cancel();
                }
                self.source.active.store(false, Ordering::Release);
                inner.take();
                self.finished.store(true, Ordering::Release);
                result.map(Some)
            }
        }
    }
    pub fn cancel(&self) {
        if !self.is_finished() {
            self.source.cancel();
        }
    }
    pub fn is_finished(&self) -> bool {
        self.finished.load(Ordering::Acquire)
    }
}
impl Drop for BrowserTableInvitationInstallationJob {
    fn drop(&mut self) {
        self.cancel();
    }
}
