//! One creation request retains its custody, immutable draft/frozen consent and
//! history claim through context publication and the existing opening stages.
use super::*;
use crate::wallet::{
    native_task,
    network_runtime::{ExecutionError, ExecutionToken},
    BrowserExecutionHandle,
};
use roundtable::runtime::{
    identity::OperationId,
    installation::{Invocation, Outcome, Progress, Step},
    stages::{self, Dispatch, Next},
    NativeClock,
};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    task::Poll,
};

type Output = Arc<BrowserTableSession>;
struct Software {
    name: String,
    own_label: Option<String>,
    members: u32,
    threshold: u32,
    formation: Vec<String>,
    wallet: Vec<String>,
    kind: BrowserTableWalletKind,
}
struct Input {
    home: PathBuf,
    custody: Custody,
    network: BrowserNetwork,
    now: u64,
    draft: Software,
}
struct Prepared {
    input: Input,
    context: SessionContext,
    publish: bool,

    ownership: session_retirement::Permit,
}
enum Work {
    Validate(Input),
    Publish(Prepared),
    Open(Prepared),
}
enum Task {
    Worker(native_task::Task<Result<Next<Work, Output>, BrowserError>>),
    Opening {
        job: opening::Job,
        receipt: Option<Invocation>,
    },
}
fn refused() -> BrowserError {
    BrowserError::Execution {
        status: crate::wallet::BrowserExecutionStatus::NeedsReconcile,
        details: "table creation requires reconciliation through its original destination".into(),
    }
}
fn software_context(
    input: &Input,
    draft: &Software,
) -> Result<(SessionContext, bool), BrowserError> {
    validate_initial_member_name(draft.own_label.as_deref())?;
    if !usize::try_from(draft.members)
        .ok()
        .zip(u16::try_from(draft.threshold).ok())
        .is_some_and(|(members, threshold)| supports_session_quorum(draft.kind, members, threshold))
    {
        return Err(invalid("quorum is outside the supported app profile"));
    }
    if draft.kind == BrowserTableWalletKind::Frost {
        seeded_custody::words_from_blob(&input.custody.bytes)?;
    }
    if draft.kind == BrowserTableWalletKind::PostQuantum {
        // Post-quantum tables run on Shrincsnet, or on regtest for tests
        // (`docs/post-quantum-multisig.md` §6.2), from twelve recovery words.
        if !matches!(
            input.network,
            BrowserNetwork::Shrincsnet | BrowserNetwork::Regtest
        ) {
            return Err(invalid("Post-quantum tables run on Shrincsnet only"));
        }
        seeded_custody::p2mr_custody(&input.custody.bytes)?;
    } else if input.network == BrowserNetwork::Shrincsnet {
        return Err(invalid("only Post-quantum tables run on Shrincsnet"));
    }
    if crate::wallet::os::exists(input.home.join(METADATA_FILE)) {
        let context = read_context(&input.home, &input.custody)?;
        if context.identity.my_slot != 0
            || mobile_network(context.identity.network)? != input.network
            || context.name != draft.name
            || context.initial_member_name != draft.own_label
            || context.identity.members != draft.members as usize
            || u32::from(context.identity.threshold) != draft.threshold
            || context.wallet_kind != draft.kind
        {
            return Err(invalid("existing table has a different identity"));
        }
        // Existing creation compatibility preserves the originally committed routes.
        return Ok((context, false));
    }
    if input.now == 0 || input.now > i64::MAX as u64 {
        return Err(invalid("creation time is unavailable"));
    }
    validate_table_name(&draft.name)
        .map_err(|_| invalid("the table name is empty, too long, or unprintable"))?;
    validate_relays(&draft.formation)?;
    validate_relays(&draft.wallet)?;
    let context = SessionContext {
        identity: Identity {
            session_id: input.custody.derive(b"session-id"),
            wallet_id: input.custody.derive(b"wallet-id"),
            network: input.network.roundtable(),
            members: draft.members as usize,
            threshold: draft.threshold as u16,
            my_slot: 0,
            table_created: input.now,
        },
        relay_sets: RelaySets::new(draft.formation.clone(), draft.wallet.clone())
            .map_err(core_error)?,
        invitation: None,
        name: draft.name.clone(),
        initial_member_name: draft.own_label.clone(),
        wallet_kind: draft.kind,
    };
    Ok((context, true))
}

struct Source {
    token: ExecutionToken,
    stopped: Arc<AtomicBool>,
    progress: Mutex<Progress>,
}
impl Source {
    fn cancel(&self) {
        self.stopped.store(true, Ordering::Release);
        if let Ok(mut p) = self.progress.lock() {
            p.stop();
        }
    }
    fn invoke(&self, step: Step) -> Result<Invocation, BrowserError> {
        self.progress
            .lock()
            .map_err(|_| refused())?
            .invoke(step)
            .map_err(|_| refused())
    }
    fn complete(&self, receipt: Invocation, success: bool) -> Result<(), BrowserError> {
        self.progress
            .lock()
            .map_err(|_| refused())?
            .complete(receipt, success)
            .map_err(|_| refused())
    }
    fn run(&self, work: Work) -> Result<Next<Work, Output>, BrowserError> {
        let _completion = self.token.begin()?;

        let step = match &work {
            Work::Validate(_) => Step::Validate,
            Work::Publish(_) => Step::PublishContext,
            _ => unreachable!(),
        };
        let receipt = self.invoke(step)?;

        let result = match work {
            Work::Validate(input) => validate_stage(input),
            Work::Publish(ready) => publish_stage(ready),
            Work::Open(_) => unreachable!("opening is a child sequence, not a nested worker wait"),
        };
        self.complete(receipt, result.is_ok())?;
        result
    }
}
#[inline(never)]
fn validate_stage(input: Input) -> Result<Next<Work, Output>, BrowserError> {
    // Claim before any context read/write. A conflicting owner refuses instead
    // of allowing another constructor to mutate its destination.

    let ownership = session_retirement::claim(&input.home)?;
    let (context, publish) = software_context(&input, &input.draft)?;
    Ok(Next::Work(Work::Publish(Prepared {
        input,
        context,
        publish,

        ownership,
    })))
}
#[inline(never)]
fn publish_stage(ready: Prepared) -> Result<Next<Work, Output>, BrowserError> {
    if ready.publish {
        write_context(&ready.input.home, &ready.input.custody, &ready.context)?;
    }
    Ok(Next::Work(Work::Open(ready)))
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
        let now = self.clock.sample().map_err(|_| refused())?.monotonic;
        now.elapsed_since(self.origin).map_err(|_| refused())?;
        Ok(stages::Current {
            owner: self.source.token.portable_owner()?,
            now,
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
    fn dispatch(&mut self, work: Work) -> Result<Dispatch<Work, Task>, BrowserError> {
        if let Work::Open(ready) = work {
            let _admission = self.source.token.begin()?;
            let Prepared {
                input,
                context,

                ownership,
                ..
            } = ready;
            let job = opening::Job::from_context(
                input.home,
                input.custody,
                context,
                input.now,
                self.source.token.clone(),
                ownership,
            )?;
            let receipt = self.source.invoke(Step::OpenSession)?;
            return Ok(Dispatch::Started(Task::Opening {
                job,
                receipt: Some(receipt),
            }));
        }
        let worker = match native_task::Reserved::new("table-create-step") {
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
            Task::Worker(worker) => worker.poll().map(|result| result.and_then(|result| result)),
            Task::Opening { job, receipt } => {
                if stopped {
                    job.cancel();
                }
                match job.poll() {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(result) => {
                        if let Err(error) = self
                            .source
                            .complete(receipt.take().ok_or_else(refused)?, result.is_ok())
                        {
                            return Poll::Ready(Err(error));
                        }
                        Poll::Ready(result.map(Next::Output))
                    }
                }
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
struct Job {
    sequence: stages::Sequence<Work, Task, Output, BrowserError>,
    host: Host,
}
impl Job {
    fn new(input: Input, token: ExecutionToken) -> Result<Self, BrowserError> {
        token.check()?;
        let owner = token.portable_owner()?;
        let mut clock = NativeClock::new().map_err(|_| refused())?;
        let origin = clock.sample().map_err(|_| refused())?.monotonic;
        let mut id = [0; 32];
        roundtable::entropy::fill(&mut id).map_err(|_| refused())?;
        let operation = OperationId::from_id(id).map_err(|_| refused())?;
        let stopped = Arc::new(AtomicBool::new(false));
        let condition = stopped.clone();
        let token = token.restricted(move || {
            if condition.load(Ordering::Acquire) {
                Err(ExecutionError::Canceled)
            } else {
                Ok(())
            }
        });
        let work = Work::Validate(input);
        let sequence = match token.deadline() {
            Some(deadline) => stages::Sequence::new(
                owner,
                clock.deadline_at(deadline).map_err(|_| refused())?,
                work,
            ),
            None => stages::Sequence::without_deadline(owner, work),
        };
        Ok(Self {
            sequence,
            host: Host {
                source: Arc::new(Source {
                    token,
                    stopped,
                    progress: Mutex::new(Progress::creation(operation)),
                }),
                clock,
                origin,
            },
        })
    }
    fn poll(&mut self) -> Poll<Result<Output, BrowserError>> {
        self.sequence.poll(&mut self.host)
    }
}
impl Drop for Job {
    fn drop(&mut self) {
        self.host.source.cancel();
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BrowserTableCreateOutcome {
    NotStarted,
    MayHaveStarted,
    Completed,
}
impl From<Outcome> for BrowserTableCreateOutcome {
    fn from(value: Outcome) -> Self {
        match value {
            Outcome::NotStarted => Self::NotStarted,
            Outcome::MayHaveStarted => Self::MayHaveStarted,
            Outcome::Completed => Self::Completed,
        }
    }
}

pub struct BrowserTableCreateJob {
    inner: Mutex<Option<Job>>,
    source: Arc<Source>,
    finished: AtomicBool,
}
impl BrowserTableCreateJob {
    fn captured(
        input: Input,
        execution: Arc<BrowserExecutionHandle>,
    ) -> Result<Arc<Self>, BrowserError> {
        let job = Job::new(input, execution.token())?;
        let source = job.host.source.clone();
        Ok(Arc::new(Self {
            inner: Mutex::new(Some(job)),
            source,
            finished: AtomicBool::new(false),
        }))
    }
    pub(super) fn wait(&self) -> Result<Output, BrowserError> {
        loop {
            match self.poll()? {
                Some(session) => return Ok(session),
                None => crate::wallet::wait::again(Duration::from_millis(1)),
            }
        }
    }
}

impl BrowserTableCreateJob {
    /// Bounded custody is consumed before returning. History validation and
    /// durable installation start only when this retained handle is polled.

    pub fn new(
        home_directory: String,
        network: BrowserNetwork,
        runtime_custody_file_descriptor: i32,
        table_name: String,
        initial_member_name: Option<String>,
        members: u32,
        threshold: u32,
        formation_relay_urls: Vec<String>,
        wallet_relay_urls: Vec<String>,
        current_time_seconds: u64,
        wallet_kind: BrowserTableWalletKind,
        execution: Arc<BrowserExecutionHandle>,
    ) -> Result<Arc<Self>, BrowserError> {
        // Preserve the compatibility constructor's cheap argument checks before
        // consuming a borrowed custody descriptor.
        validate_initial_member_name(initial_member_name.as_deref())?;
        if !usize::try_from(members)
            .ok()
            .zip(u16::try_from(threshold).ok())
            .is_some_and(|(members, threshold)| {
                supports_session_quorum(wallet_kind, members, threshold)
            })
        {
            return Err(invalid("quorum is outside the supported app profile"));
        }
        Self::captured(
            Input {
                home: private_home(&home_directory)?,
                custody: Custody::from_fd(runtime_custody_file_descriptor)?,
                network,
                now: current_time_seconds,
                draft: Software {
                    name: table_name,
                    own_label: initial_member_name,
                    members,
                    threshold,
                    formation: formation_relay_urls,
                    wallet: wallet_relay_urls,
                    kind: wallet_kind,
                },
            },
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
    /// Volatile attempt accounting never proves an empty destination or grants
    /// permission to replace its catalogue reservation, custody or saved context.
    pub fn outcome(&self) -> Result<BrowserTableCreateOutcome, BrowserError> {
        Ok(self
            .source
            .progress
            .lock()
            .map_err(|_| refused())?
            .outcome()
            .into())
    }
    pub fn is_finished(&self) -> bool {
        self.finished.load(Ordering::Acquire)
    }
}
impl Drop for BrowserTableCreateJob {
    fn drop(&mut self) {
        self.cancel();
    }
}
