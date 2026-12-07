//! One retained read turn. Capture the original review owner and episode before
//! dispatch; an invoked observation retains its in-memory evidence before delivery.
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

type Output = BrowserTableInvitationSnapshot;
type Retained = roundtable::app::invitation::InvitationSnapshot;
struct Source {
    review: Arc<BrowserTableInvitationReview>,
    token: ExecutionToken,
    target: Option<(u64, u64)>,
    authority: Authority,
    _interrupt: InterruptRegistration,
    active: Arc<AtomicBool>,
    stopped: Arc<AtomicBool>,
    clock: SharedClock,
    bound: time::Deadline,
    now: u64,
}
fn refused() -> BrowserError {
    BrowserError::Execution {
        status: crate::wallet::BrowserExecutionStatus::NeedsReconcile,
        details: "invitation observation requires reopening".into(),
    }
}
impl Source {
    fn cancel(&self) {
        self.stopped.store(true, Ordering::Release);
        if self.active.load(Ordering::Acquire) {
            self.authority.revoke();
        }
    }
    fn current(&self) -> Result<stages::Current, BrowserError> {
        let now = self.clock.sample().map_err(|_| refused())?.monotonic;
        self.bound
            .check(now)
            .map_err(|_| ExecutionError::Deadline)?;
        self.token.check()?;
        Ok(stages::Current {
            owner: self.token.portable_owner()?,
            now,
        })
    }
    fn run(&self) -> Result<Next<(), Retained>, BrowserError> {
        self.current()?;
        // Only pre-invocation lock contention yields Deferred. Once invoked,
        // the same worker completes evidence retention, even after cancellation.
        let result = self.review.observe_captured(
            self.now,
            &self.token,
            self.authority.clone(),
            self.target,
        );

        match result {
            Err(BrowserError::Execution {
                status: crate::wallet::BrowserExecutionStatus::Deferred,
                ..
            }) => Ok(Next::Work(())),
            result => result.map(|value| Next::Output(value.into())),
        }
    }
}
struct Host {
    source: Arc<Source>,
}
impl stages::Host for Host {
    type Work = ();
    type Task = native_task::Task<Result<Next<(), Retained>, BrowserError>>;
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
    fn dispatch(&mut self, (): ()) -> Result<Dispatch<(), Self::Task>, BrowserError> {
        let worker = match native_task::Reserved::new("invitation-observation-step") {
            Ok(worker) => worker,
            Err(BrowserError::Execution {
                status: crate::wallet::BrowserExecutionStatus::Limited,
                ..
            }) => return Ok(Dispatch::Pending(())),
            Err(error) => return Err(error),
        };
        let source = self.source.clone();
        Ok(Dispatch::Started(worker.start(move || source.run())?))
    }
    fn poll_task(
        &mut self,
        task: &mut Self::Task,
        _: bool,
    ) -> stages::TaskPoll<(), Retained, BrowserError> {
        task.poll().map(|result| result.and_then(|result| result))
    }
    fn can_deliver(&mut self, _: &Retained) -> Poll<Result<(), BrowserError>> {
        if let Err(error) = self.source.current() {
            return Poll::Ready(Err(error));
        }
        match self.source.review.check_target() {
            Err(BrowserError::Execution {
                status: crate::wallet::BrowserExecutionStatus::Deferred,
                ..
            }) => Poll::Pending,
            Ok(target) if target == self.source.target => Poll::Ready(Ok(())),
            Ok(_) => Poll::Ready(Err(ExecutionError::Canceled.into())),
            Err(error) => Poll::Ready(Err(error)),
        }
    }
    fn finish(output: Retained) -> Output {
        output.into()
    }
}
struct Job {
    sequence: stages::Sequence<(), <Host as stages::Host>::Task, Retained, BrowserError>,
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

pub struct BrowserTableInvitationObservationJob {
    inner: Mutex<Option<Job>>,
    source: Arc<Source>,
    finished: AtomicBool,
}

impl BrowserTableInvitationObservationJob {
    pub fn new(
        review: Arc<BrowserTableInvitationReview>,
        now: u64,
        execution: Arc<BrowserExecutionHandle>,
    ) -> Result<Arc<Self>, BrowserError> {
        let request = execution.token();
        request.check()?;
        let owner = review.execution.capture()?;
        let target = review.check_target()?;
        let authority = review.relay_execution.capture(&owner)?;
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
        let remaining = end.remaining().ok().ok_or(ExecutionError::Deadline)?;
        let bound = time::Deadline::after(sampled, remaining).map_err(|_| refused())?;
        let stopped = Arc::new(AtomicBool::new(false));
        let condition = stopped.clone();
        let clock_condition = clock.clone();
        let active = Arc::new(AtomicBool::new(true));
        let interrupt_active = active.clone();
        let cancel_authority = authority.clone();
        let interrupt = request.add_interrupt(Arc::new(move || {
            if interrupt_active.load(Ordering::Acquire) {
                cancel_authority.revoke();
            }
        }));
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
        let sequence = stages::Sequence::new(token.portable_owner()?, bound, ());
        let source = Arc::new(Source {
            review,
            token,
            target,
            authority,
            _interrupt: interrupt,
            active,
            stopped,
            clock,
            bound,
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
impl Drop for BrowserTableInvitationObservationJob {
    fn drop(&mut self) {
        self.cancel();
    }
}
