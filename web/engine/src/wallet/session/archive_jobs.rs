//! Retain exact file descriptors and original authority across native waits.
//! Invoked file/backup writes drain; only pre-invocation lock waits repeat.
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

pub use roundtable::app::bridge::envelope::ArchiveAction as BrowserTableArchiveAction;
use roundtable::app::bridge::envelope::ArchiveResult;

pub enum BrowserTableArchiveResult {
    Saved,
    Verified { snapshot: BrowserTableSnapshot },
    Matched { sha256: String },
}

// Shared results stay inside the original retained sequence. FFI conversion is
// performed only by Host::finish after the original delivery checks.
impl From<ArchiveResult> for BrowserTableArchiveResult {
    fn from(value: ArchiveResult) -> Self {
        match value {
            ArchiveResult::Saved => Self::Saved,
            ArchiveResult::Matched { sha256 } => Self::Matched { sha256 },
            ArchiveResult::Verified { snapshot } => Self::Verified {
                snapshot: *snapshot,
            },
        }
    }
}

pub(super) fn invitation_bytes(
    state: &SessionState,
    seat: u8,
) -> Result<Zeroizing<Vec<u8>>, BrowserError> {
    if !state.member.shareable_seats().contains(&seat) {
        return Err(invalid("this invitation seat is no longer available"));
    }
    // Read the current protected participant state before exporting a seat.
    state
        .member
        .negotiation_review(state.execution_now)
        .map_err(core_error)?
        .ok_or_else(|| invalid("invitation review is unavailable"))?;
    Ok(Zeroizing::new(
        state
            .member
            .negotiated_invitation(seat)
            .map_err(core_error)?
            .encode(),
    ))
}
pub(super) fn verify_sealed(
    state: &mut SessionState,
    bytes: &[u8],
) -> Result<BrowserTableSnapshot, BrowserError> {
    if matches!(
        file_kind::classify_for_restore(&bytes),
        file_kind::RoundtableUserFileKind::Invitation
    ) {
        return Err(file_kind::wrong_file(false));
    }
    let failure = || invalid("the saved recovery file could not be verified");
    if app_files::is_p2mr_recovery(bytes) {
        // A Post-quantum recovery file is current when it holds this table's Agreement and
        // every device record this device holds.
        if state.context.wallet_kind != BrowserTableWalletKind::PostQuantum
            || !state.member.is_formed()
        {
            return Err(failure());
        }
        let (network, agreement, records) = state.p2mr_recovery_parts().map_err(|_| failure())?;
        let file = crate::wallet::p2mr_tracking::decode_recovery_file(bytes, Some(network))
            .map_err(|_| failure())?;
        if file.agreement != agreement || !records.iter().all(|r| file.records.contains(r)) {
            return Err(failure());
        }
        return state.snapshot();
    }
    if !recovery::is_sealed_recovery(&bytes) {
        return Err(failure());
    }
    if !matches!(
        state.context.wallet_kind,
        BrowserTableWalletKind::ScriptMultisig | BrowserTableWalletKind::Musig2
    ) || !state.member.is_formed()
    {
        return Err(failure());
    }
    let archive = Zeroizing::new(recovery::unwrap(&state.custody, &bytes).map_err(|_| failure())?);
    let agreement = state
        .member
        .public_agreement()
        .map_err(|_| failure())?
        .ok_or_else(failure)?;
    if *archive != agreement {
        return Err(failure());
    }
    state.snapshot()
}

struct Gate {
    canceled: AtomicBool,
    clock: SharedClock,
    bound: time::Deadline,
}
impl Gate {
    fn check(&self) -> Result<(), ExecutionError> {
        if self.canceled.load(Ordering::Acquire) {
            return Err(ExecutionError::Canceled);
        }
        self.bound
            .check(
                self.clock
                    .sample()
                    .map_err(|_| ExecutionError::Canceled)?
                    .monotonic,
            )
            .map_err(|_| ExecutionError::Deadline)
    }
    fn cancel(&self) {
        self.canceled.store(true, Ordering::Release);
    }
}
enum Work {
    Write,
    Read,
    Verify(Zeroizing<Vec<u8>>),
    ObserveVerified,
}
struct Source {
    inner: Arc<Mutex<SessionState>>,
    token: ExecutionToken,
    execution: Option<ExecutionToken>,
    needs_execution: AtomicBool,
    gate: Arc<Gate>,
    file: CapturedAttachment,
    action: BrowserTableArchiveAction,
    now: u64,
    log: developer_log::DeveloperLogContext,
}
impl Source {
    fn current(&self) -> Result<stages::Current, BrowserError> {
        self.token.check()?;
        if self.needs_execution.load(Ordering::Acquire) {
            self.original_execution()?.check()?;
        }
        Ok(stages::Current {
            owner: self.token.portable_owner()?,
            now: self
                .gate
                .clock
                .sample()
                .map_err(|_| ExecutionError::Canceled)?
                .monotonic,
        })
    }
    fn original_execution(&self) -> Result<&ExecutionToken, BrowserError> {
        self.execution
            .as_ref()
            .ok_or_else(|| ExecutionError::Canceled.into())
    }

    fn run(&self, work: Work) -> Result<stages::Next<Work, ArchiveResult>, BrowserError> {
        self.current()?;
        if matches!(work, Work::Read) {
            let _invocation = self.token.begin()?;
            let bytes = read_captured_attachment(&self.file)?;

            return Ok(stages::Next::Work(Work::Verify(bytes)));
        }
        let mut state = match self.inner.try_lock() {
            Ok(state) => state,
            Err(std::sync::TryLockError::WouldBlock) => return Ok(stages::Next::Work(work)),
            Err(std::sync::TryLockError::Poisoned(_)) => {
                return Err(invalid("archive operation requires reopening"))
            }
        };

        self.current()?;
        // A pending protocol receipt temporarily hides the operating policy.
        // Keep the captured archive in this original sequence until that receipt
        // is adopted; it is not evidence that the saved archive is invalid.
        if matches!(self.action, BrowserTableArchiveAction::VerifyRecovery)
            && matches!(work, Work::Verify(_))
            && !state.poll_storage_completion(&self.inner)?
        {
            return Ok(stages::Next::Work(work));
        }
        let _invocation = self.token.begin()?;
        let result = match work {
            Work::Write => {
                let bytes = match self.action {
                    BrowserTableArchiveAction::WriteInvitation { seat } => {
                        invitation_bytes(&state, seat)?
                    }
                    BrowserTableArchiveAction::ExportRecovery => {
                        Zeroizing::new(state.recovery_export_bytes()?)
                    }
                    BrowserTableArchiveAction::ExportWatchOnly {
                        acknowledged_warning,
                    } => Zeroizing::new(state.p2mr_watch_only_bytes(acknowledged_warning)?),
                    _ => return Err(invalid("archive operation kind mismatch")),
                };
                // Invitation authorization stays locked through the write, as in
                // the original API. Public recovery copies do not hold the member.
                let held = if matches!(
                    self.action,
                    BrowserTableArchiveAction::WriteInvitation { .. }
                ) {
                    Some(state)
                } else {
                    drop(state);
                    None
                };

                write_captured_attachment(&self.file, &bytes)?;
                drop(held);
                Ok(ArchiveResult::Saved)
            }
            Work::Verify(bytes)
                if matches!(self.action, BrowserTableArchiveAction::MatchRecovery) =>
            {
                // Compare with authenticated evidence from this exact retained owner. Readback
                // during formation is a different operation: it can activate FROST execution.
                if !state.member.is_formed() {
                    return Err(invalid("the saved table is not formed"));
                }
                restore::validate_installed(&state.custody, &bytes, &state.context)?;
                if state.context.wallet_kind == BrowserTableWalletKind::Frost {
                    if frost::decode_recovery(&bytes)?
                        != state
                            .member
                            .export_frost_recovery(self.now)
                            .map_err(core_error)?
                    {
                        return Err(invalid("the recovery file belongs to another table"));
                    }
                } else if state.context.wallet_kind == BrowserTableWalletKind::PostQuantum {
                    let file = crate::wallet::p2mr_tracking::decode_recovery_file(&bytes, None)
                        .map_err(|_| invalid("the recovery file is malformed"))?;
                    let agreement = state.member.public_agreement().map_err(core_error)?;
                    if agreement.as_deref() != Some(file.agreement.as_slice()) {
                        return Err(invalid("the recovery file belongs to another table"));
                    }
                } else {
                    let opened = Zeroizing::new(recovery::unwrap(&state.custody, &bytes)?);
                    let agreement = state.member.public_agreement().map_err(core_error)?;
                    if agreement.as_deref() != Some(opened.as_slice()) {
                        return Err(invalid("the recovery file belongs to another table"));
                    }
                }
                Ok(ArchiveResult::Matched {
                    sha256: hex(&sha256::Hash::hash(&bytes).to_byte_array()),
                })
            }
            Work::Verify(bytes) => {
                if state.context.wallet_kind == BrowserTableWalletKind::Frost {
                    self.needs_execution.store(true, Ordering::Release);
                    self.current()?;
                    let _command = self.original_execution()?.begin()?;
                    let verified = logged_formation_action_with_log(
                        &self.log,
                        "formation.recovery_verify",
                        || {
                            let result =
                                frost::verify_captured(&mut state, &self.inner, &bytes, self.now);

                            drop(state);
                            result
                        },
                    )?;
                    Ok(ArchiveResult::Verified {
                        snapshot: Box::new(verified),
                    })
                } else {
                    let snapshot = verify_sealed(&mut state, &bytes)?;
                    drop(state);
                    Ok(ArchiveResult::Verified {
                        snapshot: Box::new(snapshot),
                    })
                }
            }
            Work::ObserveVerified => {
                // The original verification has already run. Collect only its
                // existing wallet-opening completion; never authenticate/activate again.
                match state.snapshot() {
                    Ok(snapshot) => Ok(ArchiveResult::Verified {
                        snapshot: Box::new(snapshot),
                    }),
                    Err(BrowserError::Execution {
                        status: crate::wallet::BrowserExecutionStatus::Deferred,
                        ..
                    }) => {
                        return Ok(stages::Next::Work(Work::ObserveVerified));
                    }
                    Err(error) => Err(error),
                }
            }
            Work::Read => unreachable!(),
        };

        match result? {
            ArchiveResult::Verified { snapshot } if snapshot.storage_pending => {
                Ok(stages::Next::Work(Work::ObserveVerified))
            }
            output => Ok(stages::Next::Output(output)),
        }
    }
}
struct Host {
    source: Arc<Source>,
}
impl stages::Host for Host {
    type Work = Work;
    type Task = native_task::Task<Result<stages::Next<Work, ArchiveResult>, BrowserError>>;
    type Output = ArchiveResult;
    type Value = BrowserTableArchiveResult;
    type Error = BrowserError;
    fn current(&mut self) -> Result<stages::Current, Self::Error> {
        self.source.current()
    }
    fn refusal(reason: stages::Refusal) -> Self::Error {
        match reason {
            stages::Refusal::Owner => ExecutionError::Canceled.into(),
            stages::Refusal::Time(_) => ExecutionError::Deadline.into(),
            stages::Refusal::Consumed => invalid("archive operation already consumed"),
        }
    }
    fn terminal(error: Self::Error) -> Self::Error {
        error
    }
    fn stop(&mut self) {
        self.source.gate.cancel();
    }
    fn dispatch(&mut self, work: Work) -> Result<stages::Dispatch<Work, Self::Task>, Self::Error> {
        let worker = match native_task::Reserved::new("table-archive") {
            Ok(worker) => worker,
            Err(BrowserError::Execution {
                status: crate::wallet::BrowserExecutionStatus::Limited,
                ..
            }) => return Ok(stages::Dispatch::Pending(work)),
            Err(error) => return Err(error),
        };
        let source = self.source.clone();
        Ok(stages::Dispatch::Started(
            worker.start(move || source.run(work))?,
        ))
    }
    fn poll_task(
        &mut self,
        task: &mut Self::Task,
        _: bool,
    ) -> stages::TaskPoll<Work, Self::Output, Self::Error> {
        task.poll().map(|r| r.and_then(|r| r))
    }
    fn can_deliver(&mut self, _: &Self::Output) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(self.source.current().map(|_| ()))
    }
    fn finish(output: Self::Output) -> Self::Value {
        output.into()
    }
}
struct Job {
    flow: stages::Sequence<Work, <Host as stages::Host>::Task, ArchiveResult, BrowserError>,
    host: Host,
}

pub struct BrowserTableArchiveJob {
    inner: Mutex<Option<Job>>,
    source: Arc<Source>,
    finished: AtomicBool,
}

impl BrowserTableArchiveJob {
    /// Pin the exact descriptor before returning. The caller must not mutate
    /// its contents/flags until completion. No content I/O or member lock here.
    /// Public exports and sealed readback need only the original session lifetime;
    /// FROST verification also requires the foreground execution captured here.

    pub fn new(
        session: Arc<BrowserTableSession>,
        action: BrowserTableArchiveAction,
        file_descriptor: i32,
        now: u64,
        request: Arc<crate::wallet::BrowserExecutionHandle>,
    ) -> Result<Arc<Self>, BrowserError> {
        let owner = session.wallet_open_owner.clone();
        owner.check()?;
        let request = request.token();
        request.check()?;
        let deadline = [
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
        .ok_or(ExecutionError::Deadline)?;
        let clock = SharedClock::new().map_err(|_| ExecutionError::Canceled)?;
        let bound = time::Deadline::after(
            clock
                .sample()
                .map_err(|_| ExecutionError::Canceled)?
                .monotonic,
            deadline.remaining().ok().ok_or(ExecutionError::Deadline)?,
        )
        .map_err(|_| ExecutionError::Deadline)?;
        let gate = Arc::new(Gate {
            canceled: AtomicBool::new(false),
            clock,
            bound,
        });
        let condition = gate.clone();
        let token = owner.restricted(move || {
            request.check()?;
            condition.check()
        });
        let writing = matches!(
            action,
            BrowserTableArchiveAction::WriteInvitation { .. }
                | BrowserTableArchiveAction::ExportRecovery
                | BrowserTableArchiveAction::ExportWatchOnly { .. }
        );
        let file = regular_fd(file_descriptor, writing)?;
        let execution = session.execution.capture().ok();
        let flow = stages::Sequence::new(
            owner.portable_owner()?,
            bound,
            if writing { Work::Write } else { Work::Read },
        );
        let source = Arc::new(Source {
            inner: session.inner.clone(),
            token,
            execution,
            needs_execution: AtomicBool::new(false),
            gate,
            file,
            action,
            now,
            log: session.developer_log(),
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
    pub fn poll(&self) -> Result<Option<BrowserTableArchiveResult>, BrowserError> {
        let mut inner = match self.inner.try_lock() {
            Ok(inner) => inner,
            Err(std::sync::TryLockError::WouldBlock) => return Ok(None),
            Err(std::sync::TryLockError::Poisoned(_)) => {
                self.cancel();
                return Err(invalid("archive operation requires reopening"));
            }
        };
        let job = inner
            .as_mut()
            .ok_or_else(|| invalid("archive operation already consumed"))?;
        match job.flow.poll(&mut job.host) {
            Poll::Pending => Ok(None),
            Poll::Ready(result) => {
                inner.take();
                self.finished.store(true, Ordering::Release);
                result.map(Some)
            }
        }
    }
    pub fn cancel(&self) {
        self.source.gate.cancel();
    }
    pub fn is_finished(&self) -> bool {
        self.finished.load(Ordering::Acquire)
    }
}
impl Drop for BrowserTableArchiveJob {
    fn drop(&mut self) {
        self.cancel();
    }
}
