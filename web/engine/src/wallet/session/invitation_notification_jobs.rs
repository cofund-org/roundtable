//! Retained local notification lifecycle work. A status refresh can save expiry;
//! it never opens a retry episode or borrows a later execution owner.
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

type Output = BrowserTableNotificationSnapshot;
type Retained = roundtable::app::invitation::NotificationSnapshot;
enum Work {
    Start { resume: bool },
    Refresh(std::collections::VecDeque<String>),
    Retry(String),
}
struct Source {
    decisions: Arc<BrowserTableInvitationDecisions>,
    token: ExecutionToken,
    stopped: Arc<AtomicBool>,
    clock: SharedClock,
    bound: time::Deadline,
    now: u64,
}
fn refused() -> BrowserError {
    BrowserError::Execution {
        status: crate::wallet::BrowserExecutionStatus::NeedsReconcile,
        details: "invitation notifications require reconciliation".into(),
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
        state.require_store()?;

        self.current()?;
        let _invocation = self.token.begin()?;
        let result = match work {
            Work::Start { .. } => {
                Next::Work(Work::Refresh(
                    state
                        .records
                        .iter()
                        .filter(|(_, record)| record.owner == 2)
                        .map(|(id, _)| id.clone())
                        .collect(),
                ))
            }
            Work::Refresh(mut ids) => {
                if let Some(id) = ids.pop_front() {
                    state.refresh_lifecycle(&id, self.now)?;

                    Next::Work(Work::Refresh(ids))
                } else {
                    Next::Output(state.notifications(self.now).into())
                }
            }
            Work::Retry(context) => {
                let output =
                    BrowserTableInvitationDecisions::retry_locked(&mut state, &context, self.now)?;

                Next::Output(output.into())
            }
        };

        Ok(result)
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
        let worker = match native_task::Reserved::new("invitation-notification-step") {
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

pub struct BrowserTableInvitationNotificationsJob {
    inner: Mutex<Option<Job>>,
    source: Arc<Source>,
    finished: AtomicBool,
}
impl BrowserTableInvitationNotificationsJob {
    fn begin(
        decisions: Arc<BrowserTableInvitationDecisions>,
        work: Work,
        now: u64,
        execution: Arc<BrowserExecutionHandle>,
    ) -> Result<Arc<Self>, BrowserError> {
        let request = execution.token();
        request.check()?;
        // Passive refresh needs only the original request: it saves local
        // expiry even when no foreground/relay owner has been adopted.
        let owner = if matches!(work, Work::Start { resume: false }) {
            request.clone()
        } else {
            decisions.execution.capture()?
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

impl BrowserTableInvitationNotificationsJob {
    pub fn snapshot(
        decisions: Arc<BrowserTableInvitationDecisions>,
        now: u64,
        execution: Arc<BrowserExecutionHandle>,
    ) -> Result<Arc<Self>, BrowserError> {
        Self::begin(decisions, Work::Start { resume: false }, now, execution)
    }

    pub fn resume(
        decisions: Arc<BrowserTableInvitationDecisions>,
        now: u64,
        execution: Arc<BrowserExecutionHandle>,
    ) -> Result<Arc<Self>, BrowserError> {
        Self::begin(decisions, Work::Start { resume: true }, now, execution)
    }

    pub fn retry(
        decisions: Arc<BrowserTableInvitationDecisions>,
        context_fingerprint: String,
        now: u64,
        execution: Arc<BrowserExecutionHandle>,
    ) -> Result<Arc<Self>, BrowserError> {
        Self::begin(decisions, Work::Retry(context_fingerprint), now, execution)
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
impl Drop for BrowserTableInvitationNotificationsJob {
    fn drop(&mut self) {
        self.cancel();
    }
}
