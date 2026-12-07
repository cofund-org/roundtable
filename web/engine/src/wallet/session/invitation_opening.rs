//! Retain one provider attachment through bounded spooling and authentication.
//! An opened review is dormant: parsing grants neither consent nor relay work.
use super::*;
use crate::wallet::{
    native_task,
    network_runtime::{ExecutionError, ExecutionToken},
    BrowserExecutionHandle,
};
use roundtable::elapsed::Deadline as NativeDeadline;
use roundtable::runtime::{
    stages::{self, Dispatch, Next},
    NativeClock,
};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    task::Poll,
};

type Output = Arc<BrowserTableInvitationReview>;
enum Work {
    Spool(crate::wallet::roundtable_common::CapturedInvitationSpool),
    Authenticate(Zeroizing<Vec<u8>>),
}
struct Source {
    token: ExecutionToken,
    stopped: Arc<AtomicBool>,
    network: BrowserNetwork,
    deadline: NativeDeadline,
}
fn refused() -> BrowserError {
    BrowserError::Execution {
        status: crate::wallet::BrowserExecutionStatus::NeedsReconcile,
        details: "invitation opening requires a new explicit request".into(),
    }
}
impl Source {
    fn cancel(&self) {
        self.stopped.store(true, Ordering::Release);
    }
    fn run(&self, work: Work) -> Result<Next<Work, Output>, BrowserError> {
        let _invocation = self.token.begin()?;

        match work {
            Work::Spool(input) => input
                .run(self.deadline)
                .map(Work::Authenticate)
                .map(Next::Work),
            Work::Authenticate(bytes) => {
                invitations::BrowserTableInvitationReview::from_bytes(bytes, self.network)
                    .map(Next::Output)
            }
        }
    }
}
struct Host {
    source: Arc<Source>,
    clock: NativeClock,
}
impl stages::Host for Host {
    type Work = Work;
    type Task = native_task::Task<Result<Next<Work, Output>, BrowserError>>;
    type Output = Output;
    type Value = Output;
    type Error = BrowserError;
    fn current(&mut self) -> Result<stages::Current, BrowserError> {
        self.source.token.check()?;
        Ok(stages::Current {
            owner: self.source.token.portable_owner()?,
            now: self.clock.sample().map_err(|_| refused())?.monotonic,
        })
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
        let worker = match native_task::Reserved::new("invitation-open-step") {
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
    ) -> stages::TaskPoll<Work, Output, BrowserError> {
        task.poll().map(|result| result.and_then(|result| result))
    }
    fn can_deliver(&mut self, _: &Output) -> Poll<Result<(), BrowserError>> {
        Poll::Ready(self.source.token.check().map_err(Into::into))
    }
    fn finish(output: Output) -> Output {
        output
    }
}
struct Job {
    sequence: stages::Sequence<Work, <Host as stages::Host>::Task, Output, BrowserError>,
    host: Host,
}
impl Drop for Job {
    fn drop(&mut self) {
        self.host.source.cancel();
    }
}

pub struct BrowserTableInvitationOpenJob {
    inner: Mutex<Option<Job>>,
    source: Arc<Source>,
    finished: AtomicBool,
}

impl BrowserTableInvitationOpenJob {
    /// Capture both original descriptors before returning. No content is read
    /// until polled. The source remains exclusively borrowed (including its
    /// shared status flags) until this job is finished, even after cancellation.
    /// The destination must be an empty private regular file. Its caller keeps
    /// it until invoked work is drained. Capacity waits spend the same five-second
    /// opening budget; no poll renews it. This job never accepts an invitation.

    pub fn new(
        source_fd: i32,
        destination_fd: i32,
        network: BrowserNetwork,
        execution: Arc<BrowserExecutionHandle>,
    ) -> Result<Arc<Self>, BrowserError> {
        let token = execution.token();
        token.check()?;
        let owner = token.portable_owner()?;
        let limit = NativeDeadline::after(Duration::from_secs(5)).map_err(|_| refused())?;
        let deadline = token
            .deadline()
            .map_or(limit, |deadline| deadline.intersect(limit));
        let mut clock = NativeClock::new().map_err(|_| refused())?;
        let until = clock.deadline_at(deadline).map_err(|_| refused())?;
        let stopped = Arc::new(AtomicBool::new(false));
        let condition = stopped.clone();
        let token = token.restricted(move || {
            if condition.load(Ordering::Acquire) {
                Err(ExecutionError::Canceled)
            } else {
                Ok(())
            }
        });
        let work = Work::Spool(
            crate::wallet::roundtable_common::CapturedInvitationSpool::new(
                source_fd,
                destination_fd,
            )?,
        );
        let source = Arc::new(Source {
            token,
            stopped,
            network,
            deadline,
        });
        let job = Job {
            sequence: stages::Sequence::new(owner, until, work),
            host: Host {
                source: source.clone(),
                clock,
            },
        };
        Ok(Arc::new(Self {
            inner: Mutex::new(Some(job)),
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
impl Drop for BrowserTableInvitationOpenJob {
    fn drop(&mut self) {
        self.cancel();
    }
}
