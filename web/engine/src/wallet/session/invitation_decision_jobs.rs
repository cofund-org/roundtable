//! One captured invitation decision. Capacity/lock waits keep the exact request;
//! cancellation drains an invoked write and never renews its execution owner.
use super::*;
use crate::wallet::{
    native_task,
    network_runtime::{ExecutionError, ExecutionToken},
    BrowserExecutionHandle,
};
use roundtable::elapsed::Deadline as NativeDeadline;
use roundtable::runtime::{
    stages::{self, Dispatch, Next},
    time, SharedClock,
};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    task::Poll,
};

type Output = BrowserTableInvitationSnapshot;
type Retained = roundtable::app::invitation::InvitationSnapshot;
enum Choice {
    Reconcile,
    Observation,
    Accept(Option<String>),
    Reject,
}

enum Work {
    Review(Choice),
}
struct Source {
    decisions: Arc<BrowserTableInvitationDecisions>,
    review: Arc<BrowserTableInvitationReview>,
    token: ExecutionToken,
    stopped: Arc<AtomicBool>,
    clock: SharedClock,
    bound: time::Deadline,
    now: u64,
}
fn refused() -> BrowserError {
    BrowserError::Execution {
        status: crate::wallet::BrowserExecutionStatus::NeedsReconcile,
        details: "invitation decision requires reconciliation".into(),
    }
}
fn try_guard<'a, T>(mutex: &'a Mutex<T>) -> Result<Option<MutexGuard<'a, T>>, BrowserError> {
    match mutex.try_lock() {
        Ok(guard) => Ok(Some(guard)),
        Err(std::sync::TryLockError::WouldBlock) => Ok(None),
        Err(std::sync::TryLockError::Poisoned(_)) => Err(refused()),
    }
}
impl Source {
    fn cancel(&self) {
        self.stopped.store(true, Ordering::Release);
    }
    fn current(&self) -> Result<stages::Current, BrowserError> {
        let now = self.clock.sample().map_err(|_| refused())?.monotonic;
        self.bound.check(now).map_err(|_| refused())?;
        self.token.check()?;
        Ok(stages::Current {
            owner: self.token.portable_owner()?,
            now,
        })
    }
    fn run(&self, work: Work) -> Result<Next<Work, Retained>, BrowserError> {
        self.current()?;
        let Some(mut state) = try_guard(&self.decisions.inner)? else {
            return Ok(Next::Work(work));
        };
        let Some(mut review) = try_guard(&self.review.inner)? else {
            return Ok(Next::Work(work));
        };
        state.require_store()?;

        self.current()?;
        let pending = Arc::downgrade(&self.review);
        let result = match &work {
            Work::Review(Choice::Reconcile) => BrowserTableInvitationDecisions::reconcile_locked(
                &mut state,
                &mut review,
                self.now,
                &self.token,
            )?,
            Work::Review(Choice::Observation) => {
                BrowserTableInvitationDecisions::observation_locked(
                    &mut state,
                    &mut review,
                    self.now,
                    &self.token,
                )?
            }
            Work::Review(choice) => {
                let (choice, name) = match choice {
                    Choice::Accept(name) => (
                        BrowserTableInvitationDecision::AcceptedPending,
                        name.clone(),
                    ),
                    Choice::Reject => (BrowserTableInvitationDecision::Rejected, None),
                    _ => unreachable!(),
                };
                BrowserTableInvitationDecisions::decide_locked(
                    &mut state,
                    &mut review,
                    pending,
                    choice,
                    name,
                    self.now,
                    &self.token,
                )?
            }
        };

        Ok(Next::Output(result.into()))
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
        let worker = match native_task::Reserved::new("invitation-decision-step") {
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
        task.poll().map(|result| result.and_then(|result| result))
    }
    fn can_deliver(&mut self, _: &Retained) -> Poll<Result<(), BrowserError>> {
        Poll::Ready(self.source.current().map(|_| ()))
    }
    fn finish(output: Retained) -> Output {
        output.into()
    }
}
struct Job {
    sequence: stages::Sequence<Work, <Host as stages::Host>::Task, Retained, BrowserError>,
    host: Host,
}
impl Drop for Job {
    fn drop(&mut self) {
        self.host.source.cancel();
    }
}

pub struct BrowserTableInvitationDecisionJob {
    inner: Mutex<Option<Job>>,
    source: Arc<Source>,
    finished: AtomicBool,
}
impl BrowserTableInvitationDecisionJob {
    fn begin(
        decisions: Arc<BrowserTableInvitationDecisions>,
        review: Arc<BrowserTableInvitationReview>,
        work: Work,
        now: u64,
        execution: Arc<BrowserExecutionHandle>,
    ) -> Result<Arc<Self>, BrowserError> {
        let request = execution.token();
        request.check()?;
        let owner = decisions.execution.capture()?;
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
        let remaining = end.remaining().ok().ok_or_else(refused)?;
        let bound = time::Deadline::after(sampled, remaining).map_err(|_| refused())?;
        let stopped = Arc::new(AtomicBool::new(false));
        let condition = stopped.clone();
        let clock_condition = clock.clone();
        let token = owner.restricted(move || {
            if condition.load(Ordering::Acquire) {
                return Err(ExecutionError::Canceled);
            }
            request.check()?;
            let now = clock_condition
                .sample()
                .map_err(|_| ExecutionError::Canceled)?
                .monotonic;
            bound.check(now).map_err(|_| ExecutionError::Deadline)
        });
        let sequence = stages::Sequence::new(token.portable_owner()?, bound, work);
        let source = Arc::new(Source {
            decisions,
            review,
            token,
            stopped,
            clock,
            bound,
            now,
        });
        let job = Job {
            sequence,
            host: Host {
                source: source.clone(),
            },
        };
        Ok(Arc::new(Self {
            inner: Mutex::new(Some(job)),
            source,
            finished: AtomicBool::new(false),
        }))
    }
}

impl BrowserTableInvitationDecisionJob {
    pub fn reconcile(
        decisions: Arc<BrowserTableInvitationDecisions>,
        review: Arc<BrowserTableInvitationReview>,
        now: u64,
        execution: Arc<BrowserExecutionHandle>,
    ) -> Result<Arc<Self>, BrowserError> {
        Self::begin(
            decisions,
            review,
            Work::Review(Choice::Reconcile),
            now,
            execution,
        )
    }

    pub fn persist_observation(
        decisions: Arc<BrowserTableInvitationDecisions>,
        review: Arc<BrowserTableInvitationReview>,
        now: u64,
        execution: Arc<BrowserExecutionHandle>,
    ) -> Result<Arc<Self>, BrowserError> {
        Self::begin(
            decisions,
            review,
            Work::Review(Choice::Observation),
            now,
            execution,
        )
    }

    pub fn accept_named(
        decisions: Arc<BrowserTableInvitationDecisions>,
        review: Arc<BrowserTableInvitationReview>,
        name: Option<String>,
        now: u64,
        execution: Arc<BrowserExecutionHandle>,
    ) -> Result<Arc<Self>, BrowserError> {
        validate_initial_member_name(name.as_deref())?;
        Self::begin(
            decisions,
            review,
            Work::Review(Choice::Accept(name)),
            now,
            execution,
        )
    }

    pub fn reject(
        decisions: Arc<BrowserTableInvitationDecisions>,
        review: Arc<BrowserTableInvitationReview>,
        now: u64,
        execution: Arc<BrowserExecutionHandle>,
    ) -> Result<Arc<Self>, BrowserError> {
        Self::begin(
            decisions,
            review,
            Work::Review(Choice::Reject),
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
                inner.take();
                self.finished.store(true, Ordering::Release);
                result.map(Some)
            }
        }
    }
    pub fn cancel(&self) {
        self.source.cancel();
    }
    pub fn is_finished(&self) -> bool {
        self.finished.load(Ordering::Acquire)
    }
}
impl Drop for BrowserTableInvitationDecisionJob {
    fn drop(&mut self) {
        self.cancel();
    }
}
