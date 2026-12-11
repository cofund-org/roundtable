//! Capture one exact request and reserve it before entering the original command.
//! Existing records are historical results, never reconstructed continuations.
use super::*;
use crate::wallet::{native_task, network_runtime::ExecutionToken};
use roundtable::elapsed::Deadline as NativeDeadline;
use roundtable::runtime::{
    identity::OwnerGeneration, stages as shared, time::Deadline, NativeClock,
};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    task::Poll,
};

struct Source {
    // Retain the original journal holder before Member, including on abandonment.
    holder: Arc<Mutex<command_store::Opening>>,
    state: Arc<Mutex<SessionState>>,
    lifetime: ExecutionToken,
    token: ExecutionToken,
    id: String,
    work_deadline: NativeDeadline,
    store_deadline: NativeDeadline,
    clock: Mutex<NativeClock>,
    work_bound: Deadline,
    owner: OwnerGeneration,
    deadline: Deadline,
    stopped: AtomicBool,
}
fn stopped() -> BrowserError {
    BrowserError::Execution {
        status: crate::wallet::BrowserExecutionStatus::NeedsReconcile,
        details: "command admission original binding stopped".into(),
    }
}
fn expired() -> BrowserError {
    BrowserError::Execution {
        status: crate::wallet::BrowserExecutionStatus::Deadline,
        details: "command admission original deadline expired".into(),
    }
}
impl Source {
    fn sample(&self) -> Result<shared::Current, BrowserError> {
        if self.stopped.load(Ordering::Acquire) {
            return Err(stopped());
        }
        self.lifetime.check()?;
        self.token.check()?;
        if self.store_deadline.remaining().is_err() {
            return Err(expired());
        }
        let now = self
            .clock
            .lock()
            .map_err(|_| stopped())?
            .sample()
            .map_err(|_| stopped())?
            .monotonic;
        self.deadline.check(now).map_err(|_| expired())?;
        Ok(shared::Current {
            owner: self.token.portable_owner()?,
            now,
        })
    }
    fn work_current(&self) -> Result<shared::Current, BrowserError> {
        self.lifetime.check()?;
        self.token.check()?;
        if self.work_deadline.remaining().is_err() {
            return Err(expired());
        }
        let now = self
            .clock
            .lock()
            .map_err(|_| stopped())?
            .sample()
            .map_err(|_| stopped())?
            .monotonic;
        self.work_bound.check(now).map_err(|_| expired())?;
        Ok(shared::Current {
            owner: self.token.portable_owner()?,
            now,
        })
    }
    fn current(&self) -> Result<(), BrowserError> {
        self.sample().map(|_| ())
    }
    fn matches(&self, session: &BrowserTableSession) -> Result<(), BrowserError> {
        if !Arc::ptr_eq(&self.state, &session.inner)
            || !Arc::ptr_eq(&self.holder, &session.command_outcomes)
        {
            return Err(stopped());
        }
        Ok(())
    }
}
struct Input {
    command: AppCommand,
    review: Option<Arc<BrowserTableReview>>,
    bytes: Vec<u8>,
}
struct Bound {
    input: Input,
    saved: SavedCommand,
    recorded: RecordedCommand,
}
pub(super) struct Ready {
    source: Arc<Source>,
    pub(super) token: ExecutionToken,
    pub(super) work_deadline: NativeDeadline,
    pub(super) request: [u8; 32],
    pub(super) command: AppCommand,
    pub(super) review: Option<Arc<BrowserTableReview>>,
    pub(super) saved: SavedCommand,
    pub(super) reservation: storage::FreshReservation,
}
impl Ready {
    pub(super) fn matches(&self, session: &BrowserTableSession) -> Result<(), BrowserError> {
        self.source.matches(session)
    }
    pub(super) fn current(
        &self,
        session: &BrowserTableSession,
    ) -> Result<shared::Current, BrowserError> {
        self.matches(session)?;
        self.source.work_current()
    }
    pub(super) fn work_bound(&self) -> Deadline {
        self.source.work_bound
    }
    pub(super) fn saved_owner(&self) -> OwnerGeneration {
        self.source.owner
    }
    pub(super) fn restricted_token(&self, stop: Arc<AtomicBool>) -> ExecutionToken {
        // Operations may retain this condition in unresolved wallet state. A
        // strong source here would cycle back through that wallet to its owner.
        let source = Arc::downgrade(&self.source);
        self.token.restricted(move || {
            if stop.load(Ordering::Acquire) {
                return Err(crate::wallet::network_runtime::ExecutionError::Canceled);
            }
            source
                .upgrade()
                .ok_or(crate::wallet::network_runtime::ExecutionError::Canceled)?
                .work_current()
                .map(|_| ())
                .map_err(|error| match error {
                    BrowserError::Execution {
                        status: crate::wallet::BrowserExecutionStatus::Deadline,
                        ..
                    } => crate::wallet::network_runtime::ExecutionError::Deadline,
                    _ => crate::wallet::network_runtime::ExecutionError::Canceled,
                })
        })
    }
    pub(super) fn preflight(
        &self,
    ) -> Result<roundtable::runtime::preflight::Preflight, BrowserError> {
        let until = self
            .work_deadline
            .intersect(NativeDeadline::after(Duration::from_secs(10)).map_err(|_| expired())?);
        let retry = self
            .source
            .clock
            .lock()
            .map_err(|_| stopped())?
            .deadline_at(until)
            .map_err(|_| expired())?;
        Ok(roundtable::runtime::preflight::Preflight::new(
            self.token.portable_owner()?,
            self.source.work_bound,
            retry,
        ))
    }
}
pub(super) enum ResultKind {
    Existing(AppCommandOutcome),
    Fresh(Box<Ready>),
}
enum Work {
    Bind(Input),
    Reserve(Box<Bound>),
}
enum Task {
    Bind(native_task::Task<Result<Box<Bound>, BrowserError>>),
    Reserve(
        command_store::jobs::Job<storage::Reservation>,
        Option<Box<Bound>>,
    ),
}
type Flow = shared::Sequence<Work, Task, ResultKind, BrowserError>;
pub(super) struct Job {
    flow: Flow,
    source: Arc<Source>,
    reservation_request: Option<[u8; 32]>,
    fallback: Option<(
        command_store::jobs::Job<Option<storage::Snapshot>>,
        BrowserError,
    )>,
    completed: bool,
}
impl Job {
    pub(super) fn new_stoppable(
        session: &BrowserTableSession,
        id: String,
        command: AppCommand,
        review: Option<Arc<BrowserTableReview>>,
        canceled: Arc<AtomicBool>,
    ) -> Result<Self, BrowserError> {
        valid_id(&id)?;
        let token = session.execution.capture()?.restricted(move || {
            if canceled.load(Ordering::Acquire) {
                Err(crate::wallet::network_runtime::ExecutionError::Canceled)
            } else {
                Ok(())
            }
        });
        let now = roundtable::elapsed::Instant::now().map_err(|_| expired())?;
        let work_deadline =
            NativeDeadline::from_start(now, Duration::from_secs(120)).map_err(|_| expired())?;
        let work_deadline = token
            .deadline()
            .map_or(work_deadline, |until| until.intersect(work_deadline));
        let store_deadline = work_deadline.intersect(
            NativeDeadline::from_start(now, Duration::from_secs(10)).map_err(|_| expired())?,
        );
        // Bound allocation before serialization, preserving the existing exact
        // serialized-byte limit and every previously valid command.
        let fields = match &command {
            AppCommand::PreparePayment {
                recipient,
                endpoint,
                ..
            } => [recipient.as_str(), endpoint.as_str(), ""],
            AppCommand::PrepareReplacement {
                parent_txid,
                recipient,
                endpoint,
                ..
            } => [parent_txid.as_str(), recipient.as_str(), endpoint.as_str()],
            AppCommand::Resume {
                endpoint,
                acknowledgement,
            }
            | AppCommand::Approve {
                endpoint,
                acknowledgement,
            } => [
                endpoint.as_str(),
                acknowledgement.as_deref().unwrap_or(""),
                "",
            ],
            AppCommand::Republish { txid } => [txid.as_str(), "", ""],
            AppCommand::Decline => ["", "", ""],
        };
        if fields
            .iter()
            .any(|field| field.len() > app::MAX_COMMAND_BYTES)
        {
            return Err(invalid("command arguments exceed their bound"));
        }
        let bytes = serde_json::to_vec(&command).map_err(core_error)?;
        if bytes.len() > app::MAX_COMMAND_BYTES {
            return Err(invalid("command arguments exceed their bound"));
        }
        let mut clock = NativeClock::new().map_err(|_| stopped())?;
        let deadline = clock.deadline_at(store_deadline).map_err(|_| expired())?;
        let work_bound = clock.deadline_at(work_deadline).map_err(|_| expired())?;
        let owner = token.portable_owner()?;
        let flow = Flow::new(
            owner,
            deadline,
            Work::Bind(Input {
                command,
                review,
                bytes,
            }),
        );
        Ok(Self {
            flow,
            source: Arc::new(Source {
                holder: session.command_outcomes.clone(),
                state: session.inner.clone(),
                lifetime: session.wallet_open_owner.clone(),
                token,
                id,
                work_deadline,
                store_deadline,
                clock: Mutex::new(clock),
                work_bound,
                owner,
                deadline,
                stopped: AtomicBool::new(false),
            }),
            reservation_request: None,
            fallback: None,
            completed: false,
        })
    }
    pub(super) fn poll(
        &mut self,
        session: &BrowserTableSession,
    ) -> Poll<Result<ResultKind, BrowserError>> {
        self.flow.poll(&mut Adapter {
            session,
            source: &self.source,
            reservation_request: &mut self.reservation_request,
        })
    }
    /// Bounded saved-fact recovery after the original admission has drained.
    /// Never rebuilds a failed admission or turns an existing row into Fresh.
    pub(super) fn poll_recovering(
        &mut self,
        session: &BrowserTableSession,
    ) -> Poll<Result<ResultKind, BrowserError>> {
        if self.completed {
            return Poll::Ready(Err(stopped()));
        }
        if let Some((job, _)) = &mut self.fallback {
            let binding = self.source.matches(session);
            if binding.is_err() {
                job.stop();
            }
            let result = match job.poll() {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(result) => result,
            };
            let (_, error) = self.fallback.take().expect("fallback consumed once");
            self.completed = true;
            binding?;
            return Poll::Ready(match result {
                Ok(Some(snapshot)) if Some(snapshot.saved.request) == self.reservation_request => {
                    Ok(ResultKind::Existing(snapshot.saved.outcome))
                }
                _ => Err(error),
            });
        }
        match self.poll(session) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(value)) => {
                self.completed = true;
                Poll::Ready(Ok(value))
            }
            Poll::Ready(Err(error)) => {
                // Do this after draining the original task, before looking up facts.
                self.completed = true;
                self.source.matches(session)?;
                if self.reservation_request.is_some() {
                    if let Ok(job) = storage::read(session, self.source.id.clone()) {
                        self.fallback = Some((job, error));
                        self.completed = false;
                        return Poll::Pending;
                    }
                }
                Poll::Ready(Err(error))
            }
        }
    }
}
struct Adapter<'a> {
    session: &'a BrowserTableSession,
    source: &'a Arc<Source>,
    reservation_request: &'a mut Option<[u8; 32]>,
}
impl shared::Host for Adapter<'_> {
    type Work = Work;
    type Task = Task;
    type Output = ResultKind;
    type Value = ResultKind;
    type Error = BrowserError;
    fn current(&mut self) -> Result<shared::Current, BrowserError> {
        self.source.matches(self.session)?;
        self.source.sample()
    }
    fn refusal(reason: shared::Refusal) -> BrowserError {
        match reason {
            shared::Refusal::Time(_) => expired(),
            _ => stopped(),
        }
    }
    fn terminal(error: BrowserError) -> BrowserError {
        match error {
            BrowserError::Execution {
                status: crate::wallet::BrowserExecutionStatus::Deferred,
                ..
            } => stopped(),
            error => error,
        }
    }
    fn stop(&mut self) {
        self.source.stopped.store(true, Ordering::Release);
    }
    fn dispatch(&mut self, work: Work) -> Result<shared::Dispatch<Work, Task>, BrowserError> {
        Ok(shared::Dispatch::Started(match work {
            Work::Bind(input) => {
                let worker = match native_task::Reserved::new("command-request-binding") {
                    Ok(worker) => worker,
                    Err(BrowserError::Execution {
                        status: crate::wallet::BrowserExecutionStatus::Limited,
                        ..
                    }) => return Ok(shared::Dispatch::Pending(Work::Bind(input))),
                    Err(error) => return Err(error),
                };
                let source = self.source.clone();
                Task::Bind(worker.start(move || bind(source, input))?)
            }
            Work::Reserve(bound) => {
                let source = self.source.clone();
                let job = storage::reserve_checked(
                    self.session,
                    &source.token.clone(),
                    source.store_deadline,
                    bound.recorded,
                    &bound.saved,
                    move || source.current(),
                )?;
                *self.reservation_request = Some(bound.saved.request);
                Task::Reserve(job, Some(bound))
            }
        }))
    }
    fn poll_task(
        &mut self,
        task: &mut Task,
        stopping: bool,
    ) -> shared::TaskPoll<Work, ResultKind, BrowserError> {
        match task {
            Task::Bind(task) => task
                .poll()
                .map(|result| result?.map(|bound| shared::Next::Work(Work::Reserve(bound)))),
            Task::Reserve(job, bound) => {
                if stopping {
                    job.stop();
                }
                job.poll().map(|result| {
                    result.map(|reservation| {
                        shared::Next::Output(match reservation {
                            storage::Reservation::Existing(outcome) => {
                                ResultKind::Existing(outcome)
                            }
                            storage::Reservation::Fresh(reservation) => {
                                let bound =
                                    bound.take().expect("reservation completion consumed once");
                                ResultKind::Fresh(Box::new(Ready {
                                    source: self.source.clone(),
                                    token: self.source.token.clone(),
                                    work_deadline: self.source.work_deadline,
                                    request: bound.saved.request,
                                    command: bound.input.command,
                                    review: bound.input.review,
                                    saved: bound.saved,
                                    reservation,
                                }))
                            }
                        })
                    })
                })
            }
        }
    }
    fn can_deliver(&mut self, _: &ResultKind) -> Poll<Result<(), BrowserError>> {
        Poll::Ready(Ok(()))
    }
    fn finish(output: ResultKind) -> ResultKind {
        output
    }
}
fn bind(source: Arc<Source>, input: Input) -> Result<Box<Bound>, BrowserError> {
    source.current()?;
    let commitment = if let Some(review) = &input.review {
        loop {
            source.current()?;
            match source.state.try_lock() {
                Ok(state) => {
                    break Some(match &review.review {
                        Reviewed::Payment(payment) => state.member.review_authority_id(payment),
                        Reviewed::PostQuantum { commitment, .. } => *commitment,
                    })
                }
                Err(std::sync::TryLockError::WouldBlock) => {
                    crate::wallet::wait::pause(Duration::from_millis(5))?;
                }
                Err(_) => return Err(stopped()),
            }
        }
    } else {
        None
    };

    let request = app::request_digest(&input.bytes, commitment)
        .ok_or_else(|| invalid("command arguments exceed their bound"))?;
    let preparation = matches!(
        input.command,
        AppCommand::PreparePayment { .. } | AppCommand::PrepareReplacement { .. }
    );
    let subject = match &input.command {
        AppCommand::PreparePayment { .. } | AppCommand::PrepareReplacement { .. } => None,
        AppCommand::Decline | AppCommand::Resume { .. } | AppCommand::Approve { .. } => Some(
            input
                .review
                .as_ref()
                .ok_or_else(|| invalid("command requires the retained review"))?
                .review
                .txid()
                .to_string(),
        ),
        AppCommand::Republish { txid } => Some(parse_txid(txid)?.to_string()),
    };
    let recorded = RecordedCommand::new(&source.id, request, Some(source.work_deadline))?;
    let saved = SavedCommand {
        invocation_opening: None,
        failure: None,
        preparation,
        command: Some(input.command.clone()),
        review_commitment: commitment,
        schema: 2,
        request,
        outcome: AppCommandOutcome {
            operation_id: source.id.clone(),
            status: AppCommandStatus::NeedsReconcile,
            txid: subject,
            refresh_pending: true,
            execution_generation: Some(source.token.generation()),
            invocation: AppCommandInvocation::NotStarted,
            signed: None,
        },
    };
    source.current()?;
    Ok(Box::new(Bound {
        input,
        saved,
        recorded,
    }))
}
