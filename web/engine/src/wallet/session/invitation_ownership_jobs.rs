//! Original journal/member/enrollment ownership through local durable transfers.
//! An invoked transfer drains its original completion duty before leases leave.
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

pub use roundtable::app::invitation::InvitationOwnershipResult as BrowserTableInvitationOwnershipResult;

type Output = BrowserTableInvitationOwnershipResult;
enum MemberWork {
    Register,
    Reconcile,
    Retire,
}
enum Work {
    Pause,
    Member(MemberWork),
}
struct MemberSource {
    state: Arc<Mutex<SessionState>>,
    token: ExecutionToken,
}
pub(super) struct Source {
    decisions: Arc<BrowserTableInvitationDecisions>,
    token: ExecutionToken,
    member: Option<MemberSource>,
    stopped: Arc<AtomicBool>,
    clock: SharedClock,
    bound: time::Deadline,
    now: u64,
}
fn refused() -> BrowserError {
    BrowserError::Execution {
        status: crate::wallet::BrowserExecutionStatus::NeedsReconcile,
        details: "invitation ownership requires reconciliation".into(),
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
    fn run(&self, work: Work) -> Result<Next<Work, Output>, BrowserError> {
        self.current()?;
        let Some(mut state) = try_guard(&self.decisions.inner)? else {
            return Ok(Next::Work(work));
        };
        if !matches!(work, Work::Pause) {
            state.require_store()?;
        }
        let mut member = match &self.member {
            Some(source) => match try_guard(&source.state)? {
                Some(member) => Some(member),
                None => return Ok(Next::Work(work)),
            },
            None => None,
        };

        self.current()?;
        let _invocation = self.token.begin()?;
        let result = match &work {
            Work::Pause => {
                BrowserTableInvitationDecisions::pause_locked(&mut state);
                Next::Output(Output::Complete)
            }
            Work::Member(choice) => {
                let member = member.as_deref_mut().ok_or_else(refused)?;
                match choice {
                    MemberWork::Register | MemberWork::Reconcile => {
                        state.reconcile_negotiated_member(member, self.now)?;
                        Next::Output(Output::Complete)
                    }
                    MemberWork::Retire => Next::Output(Output::Retired {
                        receipt: state.retire_negotiated_member(member, self.now)?,
                    }),
                }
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
    type Task = native_task::Task<Result<Next<Work, Output>, BrowserError>>;
    type Output = Output;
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
        let worker = match native_task::Reserved::new("invitation-ownership-step") {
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
        Poll::Ready(self.source.current().map(|_| ()))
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

pub struct BrowserTableInvitationOwnershipJob {
    inner: Mutex<Option<Job>>,
    source: Arc<Source>,
    finished: AtomicBool,
}
impl BrowserTableInvitationOwnershipJob {
    fn begin(
        decisions: Arc<BrowserTableInvitationDecisions>,
        work: Work,
        member: Option<MemberSource>,
        now: u64,
        execution: Arc<BrowserExecutionHandle>,
    ) -> Result<Arc<Self>, BrowserError> {
        let request = execution.token();
        request.check()?;
        // Registration/reconciliation transfer local facts and work before
        // foreground adoption. Pause is cleanup under the caller's request;
        // its journal execution was already revoked by its constructor.
        let owner = if matches!(
            work,
            Work::Pause | Work::Member(MemberWork::Register | MemberWork::Reconcile)
        ) {
            request.clone()
        } else {
            decisions.execution.capture()?
        };
        let member_token = member.as_ref().map(|source| source.token.clone());
        if let Some(token) = &member_token {
            token.check()?;
        }
        let end = [
            Some(
                NativeDeadline::after(Duration::from_secs(10))
                    .map_err(|_| crate::wallet::network_runtime::ExecutionError::Deadline)?,
            ),
            owner.deadline(),
            request.deadline(),
            member_token.as_ref().and_then(ExecutionToken::deadline),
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
            if let Some(token) = &member_token {
                token.check()?;
            }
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
            member,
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

impl BrowserTableInvitationOwnershipJob {
    pub fn pause(
        decisions: Arc<BrowserTableInvitationDecisions>,
        execution: Arc<BrowserExecutionHandle>,
    ) -> Result<Arc<Self>, BrowserError> {
        // Revocation is immediate even if cleanup must wait for a borrower or
        // construction refuses an expired/canceled request. No permission is renewed.
        decisions.revoke_execution();
        Self::begin(decisions, Work::Pause, None, 0, execution)
    }

    pub fn register(
        decisions: Arc<BrowserTableInvitationDecisions>,
        session: Arc<BrowserTableSession>,
        now: u64,
        execution: Arc<BrowserExecutionHandle>,
    ) -> Result<Arc<Self>, BrowserError> {
        Self::member_job(decisions, session, MemberWork::Register, now, execution)
    }

    pub fn reconcile(
        decisions: Arc<BrowserTableInvitationDecisions>,
        session: Arc<BrowserTableSession>,
        now: u64,
        execution: Arc<BrowserExecutionHandle>,
    ) -> Result<Arc<Self>, BrowserError> {
        Self::member_job(decisions, session, MemberWork::Reconcile, now, execution)
    }

    pub fn retire(
        decisions: Arc<BrowserTableInvitationDecisions>,
        session: Arc<BrowserTableSession>,
        now: u64,
        execution: Arc<BrowserExecutionHandle>,
    ) -> Result<Arc<Self>, BrowserError> {
        Self::member_job(decisions, session, MemberWork::Retire, now, execution)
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
impl Drop for BrowserTableInvitationOwnershipJob {
    fn drop(&mut self) {
        self.cancel();
    }
}

impl BrowserTableInvitationOwnershipJob {
    fn member_job(
        decisions: Arc<BrowserTableInvitationDecisions>,
        session: Arc<BrowserTableSession>,
        choice: MemberWork,
        now: u64,
        execution: Arc<BrowserExecutionHandle>,
    ) -> Result<Arc<Self>, BrowserError> {
        // The retained inner keeps the original Member/custody lease alive;
        // dropping its FFI session still revokes future invocation/delivery.
        let member = MemberSource {
            state: session.inner.clone(),
            token: session.wallet_open_owner.clone(),
        };
        Self::begin(
            decisions,
            Work::Member(choice),
            Some(member),
            now,
            execution,
        )
    }
}
