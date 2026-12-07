//! Cold opening retains one destination/custody/clock while prior ownership
//! drains. Native compatibility uses the same inspection and construction.
use super::*;
use crate::wallet::{
    native_task,
    network_runtime::{ExecutionError, ExecutionToken},
    BrowserExecutionHandle,
};
use roundtable::runtime::{
    stages::{self, Dispatch, Next},
    NativeClock,
};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    task::Poll,
};

type Output = Arc<BrowserTableSession>;
struct Input {
    home: PathBuf,
    custody: Custody,
    now: u64,
}
enum Loaded {
    Ordinary {
        input: Input,
        context: SessionContext,
        recipe: bool,
    },
    Restore {
        input: Input,
        archive: Zeroizing<Vec<u8>>,
    },
}
impl Loaded {
    fn home(&self) -> &Path {
        match self {
            Self::Ordinary { input, .. } | Self::Restore { input, .. } => &input.home,
        }
    }
}
fn inspect(input: Input) -> Result<Loaded, BrowserError> {
    let recipe = restore::read(&input.home, &input.custody)?;
    if !restore::context_exists(&input.home)? {
        if let Some(archive) = recipe {
            return Ok(Loaded::Restore {
                input,
                archive: Zeroizing::new(archive),
            });
        }
    }
    let context = read_context(&input.home, &input.custody)?;
    if let Some(archive) = &recipe {
        restore::validate_installed(&input.custody, archive, &context)?;
    }

    Ok(Loaded::Ordinary {
        input,
        context,
        recipe: recipe.is_some(),
    })
}
/// An earlier import can finish while this original opening waits for its
/// history claim. Reconcile that progress against the captured archive, never
/// create a replacement request or replay a completed installation.
fn after_claim(loaded: Loaded) -> Result<Loaded, BrowserError> {
    let Loaded::Restore { input, archive } = loaded else {
        return Ok(loaded);
    };
    let recipe = restore::read(&input.home, &input.custody)?;
    if recipe
        .as_ref()
        .is_some_and(|current| current.as_slice() != archive.as_slice())
    {
        return Err(invalid("saved recovery recipe changed while opening"));
    }
    if restore::context_exists(&input.home)? {
        let context = read_context(&input.home, &input.custody)?;
        restore::validate_installed(&input.custody, &archive, &context)?;
        return Ok(Loaded::Ordinary {
            input,
            context,
            recipe: recipe.is_some(),
        });
    }
    if recipe.is_none() {
        return Err(invalid(
            "saved recovery recipe disappeared before installation",
        ));
    }
    Ok(Loaded::Restore { input, archive })
}
fn deliver(ordinary: Ordinary, member: Member) -> Result<Output, BrowserError> {
    let Ordinary {
        input,
        context,
        recipe,

        ownership,
    } = ordinary;
    let home = input.home.clone();
    let session = BrowserTableSession::with_member(
        input.home,
        input.custody,
        context,
        member,
        input.now,
        ownership,
    )?;
    if recipe {
        restore::finish(&home);
    }
    Ok(session)
}
/// Existing callers still receive an immediate refusal if another owner holds
/// this history. This wait is never used by the suspending application path.
pub(super) fn open(home: PathBuf, custody: Custody, now: u64) -> Result<Output, BrowserError> {
    match inspect(Input { home, custody, now })? {
        Loaded::Restore { input, archive } => {
            restore::install(input.home, input.custody, &archive, input.now, true)
        }
        Loaded::Ordinary {
            input,
            context,
            recipe,
        } => {
            let ownership = session_retirement::claim(&input.home)?;
            let home = input.home.clone();
            let session = BrowserTableSession::construct_owned(
                input.home,
                input.custody,
                context,
                input.now,
                ownership,
            )?;
            if recipe {
                restore::finish(&home);
            }
            Ok(session)
        }
    }
}
struct Claimed {
    loaded: Loaded,

    ownership: session_retirement::Permit,
}
struct Ordinary {
    input: Input,
    context: SessionContext,
    recipe: bool,

    ownership: session_retirement::Permit,
}
enum Work {
    Inspect(Input),
    Claim(Loaded),
    Construct(Claimed),
    // Drop the store-owning value before Ordinary releases its history claim.
    Member(Box<(Participant, Ordinary)>),
    Session(Box<(Member, Ordinary)>),
}
enum Task {
    Worker(native_task::Task<Result<Next<Work, Output>, BrowserError>>),
    Restore(restore::Job),
}
struct Source {
    token: ExecutionToken,
    canceled: Arc<AtomicBool>,
}
impl Source {
    fn cancel(&self) {
        self.canceled.store(true, Ordering::Release);
    }
    fn run(&self, work: Work) -> Result<Next<Work, Output>, BrowserError> {
        let _completion = self.token.begin()?;

        match work {
            Work::Inspect(input) => Ok(Next::Work(Work::Claim(inspect(input)?))),
            Work::Claim(loaded) => {
                let ownership = match session_retirement::claim(loaded.home()) {
                    Ok(ownership) => ownership,
                    Err(BrowserError::Execution {
                        status: crate::wallet::BrowserExecutionStatus::Deferred,
                        ..
                    }) => return Ok(Next::Work(Work::Claim(loaded))),
                    Err(error) => return Err(error),
                };
                Ok(Next::Work(Work::Construct(Claimed {
                    loaded: after_claim(loaded)?,

                    ownership,
                })))
            }
            Work::Construct(claimed) => construct_stage(claimed),
            Work::Member(ready) => member_stage(ready),
            Work::Session(ready) => session_stage(ready),
        }
    }
}

// Separate stack frames as well as scheduling turns: Member is a large native
// value, and combining its moves in one debug dispatcher exceeds worker stacks.
#[inline(never)]
fn construct_stage(claimed: Claimed) -> Result<Next<Work, Output>, BrowserError> {
    match claimed.loaded {
        Loaded::Ordinary {
            input,
            context,
            recipe,
        } => {
            let ready = Ordinary {
                input,
                context,
                recipe,

                ownership: claimed.ownership,
            };

            let participant = BrowserTableSession::construct_participant(
                &ready.input.home,
                &ready.input.custody,
                &ready.context,
                ready.input.now,
            )?;
            Ok(Next::Work(Work::Member(Box::new((participant, ready)))))
        }
        Loaded::Restore { .. } => {
            unreachable!("restore phases are polled, never nested worker waits")
        }
    }
}
#[inline(never)]
fn member_stage(ready: Box<(Participant, Ordinary)>) -> Result<Next<Work, Output>, BrowserError> {
    let (participant, ready) = *ready;
    let member = BrowserTableSession::construct_member(
        &ready.input.home,
        &ready.context,
        participant,
        ready.input.now,
    )?;
    Ok(Next::Work(Work::Session(Box::new((member, ready)))))
}
#[inline(never)]
fn session_stage(ready: Box<(Member, Ordinary)>) -> Result<Next<Work, Output>, BrowserError> {
    let (member, ready) = *ready;
    Ok(Next::Output(deliver(ready, member)?))
}
fn unavailable() -> BrowserError {
    BrowserError::Execution {
        status: crate::wallet::BrowserExecutionStatus::NeedsReconcile,
        details: "saved table opening requires reconciliation".into(),
    }
}
struct Host {
    source: Arc<Source>,
    clock: NativeClock,
    origin: roundtable::runtime::time::Moment,
}
impl stages::Host for Host {
    type Work = Work;
    type Task = Task;
    type Output = Output;
    type Value = Output;
    type Error = BrowserError;
    fn current(&mut self) -> Result<stages::Current, BrowserError> {
        self.source.token.check()?;
        let now = self.clock.sample().map_err(|_| unavailable())?.monotonic;
        now.elapsed_since(self.origin).map_err(|_| unavailable())?;
        Ok(stages::Current {
            owner: self.source.token.portable_owner()?,
            now,
        })
    }
    fn refusal(reason: stages::Refusal) -> BrowserError {
        match reason {
            stages::Refusal::Owner => ExecutionError::Canceled.into(),
            stages::Refusal::Time(_) => ExecutionError::Deadline.into(),
            stages::Refusal::Consumed => unavailable(),
        }
    }
    fn terminal(error: BrowserError) -> BrowserError {
        error
    }
    fn stop(&mut self) {
        self.source.cancel();
    }
    fn dispatch(&mut self, work: Work) -> Result<Dispatch<Work, Task>, BrowserError> {
        if let Work::Construct(Claimed {
            loaded: Loaded::Restore { input, archive },

            ownership,
        }) = work
        {
            return Ok(Dispatch::Started(Task::Restore(
                restore::Job::new_with_claim(
                    input.home,
                    input.custody,
                    archive.to_vec(),
                    input.now,
                    true,
                    self.source.token.clone(),
                    Some(ownership),
                )?,
            )));
        }
        let worker = match native_task::Reserved::new("table-open-step") {
            Ok(worker) => worker,
            Err(BrowserError::Execution {
                status: crate::wallet::BrowserExecutionStatus::Limited,
                ..
            }) => return Ok(Dispatch::Pending(work)),
            Err(error) => return Err(error),
        };
        let source = self.source.clone();
        Ok(Dispatch::Started(Task::Worker(
            worker.start(move || source.run(work))?,
        )))
    }
    fn poll_task(
        &mut self,
        task: &mut Task,
        stopped: bool,
    ) -> stages::TaskPoll<Work, Output, BrowserError> {
        match task {
            Task::Worker(task) => task.poll().map(|result| result.and_then(|result| result)),
            Task::Restore(job) => {
                if stopped {
                    job.cancel();
                }
                job.poll().map(|result| result.map(Next::Output))
            }
        }
    }
    fn can_deliver(&mut self, _: &Output) -> Poll<Result<(), BrowserError>> {
        Poll::Ready(self.source.token.check().map_err(Into::into))
    }
    fn finish(output: Output) -> Output {
        output
    }
}
pub(super) struct Job {
    sequence: stages::Sequence<Work, Task, Output, BrowserError>,
    host: Host,
}
impl Job {
    /// Creation has already authenticated/published the original context and
    /// owns its claim. Continue it directly, without rereading or reclaiming.
    pub(super) fn from_context(
        home: PathBuf,
        custody: Custody,
        context: SessionContext,
        now: u64,
        token: ExecutionToken,
        ownership: session_retirement::Permit,
    ) -> Result<Self, BrowserError> {
        Self::from_work(
            Work::Construct(Claimed {
                loaded: Loaded::Ordinary {
                    input: Input { home, custody, now },
                    context,
                    recipe: false,
                },

                ownership,
            }),
            token,
        )
    }
    pub(super) fn cancel(&self) {
        self.host.source.cancel();
    }
    fn new(
        home: PathBuf,
        custody: Custody,
        now: u64,
        token: ExecutionToken,
    ) -> Result<Self, BrowserError> {
        Self::from_work(Work::Inspect(Input { home, custody, now }), token)
    }
    fn from_work(work: Work, token: ExecutionToken) -> Result<Self, BrowserError> {
        token.check()?;
        let owner = token.portable_owner()?;
        let mut clock = NativeClock::new().map_err(|_| unavailable())?;
        let origin = clock.sample().map_err(|_| unavailable())?.monotonic;
        let canceled = Arc::new(AtomicBool::new(false));
        let condition = canceled.clone();
        let token = token.restricted(move || {
            if condition.load(Ordering::Acquire) {
                Err(ExecutionError::Canceled)
            } else {
                Ok(())
            }
        });
        let sequence = match token.deadline() {
            Some(deadline) => stages::Sequence::new(
                owner,
                clock.deadline_at(deadline).map_err(|_| unavailable())?,
                work,
            ),
            None => stages::Sequence::without_deadline(owner, work),
        };
        Ok(Self {
            sequence,
            host: Host {
                source: Arc::new(Source { token, canceled }),
                clock,
                origin,
            },
        })
    }
    pub(super) fn poll(&mut self) -> Poll<Result<Output, BrowserError>> {
        self.sequence.poll(&mut self.host)
    }
}
impl Drop for Job {
    fn drop(&mut self) {
        self.host.source.cancel();
    }
}

pub struct BrowserTableOpenJob {
    inner: Mutex<Option<Job>>,
    source: Arc<Source>,
    finished: AtomicBool,
}

impl BrowserTableOpenJob {
    /// Consume bounded custody before returning; construction and history reads
    /// occur only when the retained job is polled. No descriptor survives here.

    pub fn new(
        home_directory: String,
        runtime_custody_file_descriptor: i32,
        current_time_seconds: u64,
        execution: Arc<BrowserExecutionHandle>,
    ) -> Result<Arc<Self>, BrowserError> {
        let job = Job::new(
            private_home(&home_directory)?,
            Custody::from_fd(runtime_custody_file_descriptor)?,
            current_time_seconds,
            execution.token(),
        )?;
        let source = job.host.source.clone();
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
                return Err(unavailable());
            }
        };
        let job = inner.as_mut().ok_or_else(unavailable)?;
        match job.poll() {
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
impl Drop for BrowserTableOpenJob {
    fn drop(&mut self) {
        self.cancel();
    }
}
