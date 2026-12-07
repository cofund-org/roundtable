//! Retained local journal jobs. Polling dispatches the original action once;
//! neither a busy opening nor worker capacity reconstructs it or its deadline.
use super::*;
use roundtable::elapsed::Deadline as NativeDeadline;
use roundtable::runtime::{
    identity::{command_record_digest, RecordKey, RecordReadKey},
    records::{PendingRecord, PendingRecordRead, RecordReadReceipt},
    time::Deadline,
};

struct Source {
    // Release the extra journal handle before the state-owned Member.
    holder: Arc<Mutex<Opening>>,
    state: Arc<Mutex<SessionState>>,
    token: ExecutionToken,
    deadline: NativeDeadline,
    operation: OperationId,
    clock: Mutex<NativeClock>,
    portable_deadline: Deadline,
    stopped: std::sync::atomic::AtomicBool,
}
fn stopped() -> BrowserError {
    BrowserError::Execution {
        status: crate::wallet::BrowserExecutionStatus::NeedsReconcile,
        details: "command storage job binding requires reconciliation".into(),
    }
}
fn expired() -> BrowserError {
    BrowserError::Execution {
        status: crate::wallet::BrowserExecutionStatus::Deadline,
        details: "command storage job original deadline expired".into(),
    }
}
impl Source {
    fn check(&self) -> Result<(), BrowserError> {
        if self.stopped.load(std::sync::atomic::Ordering::Acquire) {
            return Err(stopped());
        }
        self.token.check()?;
        if self.deadline.remaining().is_err() {
            return Err(expired());
        }
        Ok(())
    }
    fn current(&self) -> Result<(), BrowserError> {
        self.check()?;
        let now = self
            .clock
            .lock()
            .map_err(|_| stopped())?
            .sample()
            .map_err(|_| stopped())?
            .monotonic;
        self.portable_deadline.check(now).map_err(|_| expired())
    }
}
pub(in crate::wallet::session) struct Context<'a> {
    holder: &'a mut Opening,
    source: &'a Source,
    clock: &'a mut NativeClock,
    next: EffectPhase,
}
impl Context<'_> {
    fn current(&mut self) -> Result<(), BrowserError> {
        self.source.check()?;
        self.source
            .portable_deadline
            .check(self.clock.sample().map_err(|_| stopped())?.monotonic)
            .map_err(|_| expired())
    }
    fn phase(&mut self) -> Result<EffectPhase, BrowserError> {
        let phase = self.next;
        self.next = phase.next().map_err(|_| stopped())?;
        Ok(phase)
    }
    fn operation(&self) -> Result<OperationKey, BrowserError> {
        Ok(OperationKey::new(
            self.holder.scope,
            self.source.token.portable_owner()?,
            self.source.operation,
        ))
    }
    pub(in crate::wallet::session) fn name(&mut self, id: &str) -> Result<String, BrowserError> {
        if id.is_empty() || id.len() > 128 || !id.is_ascii() {
            return Err(invalid("command operation identifier is invalid"));
        }
        Ok(format!("o-{}", self.holder.ready()?.id(id.as_bytes())))
    }
    pub(in crate::wallet::session) fn read(
        &mut self,
        name: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, BrowserError> {
        self.current()?;
        if name.is_empty() || name.len() > 128 || !name.is_ascii() {
            return Err(invalid("command record name exceeds its bound"));
        }
        let key = RecordReadKey::new(self.operation()?, self.phase()?, name.as_bytes());
        let mut pending = PendingRecordRead::offered(key, self.source.portable_deadline);
        pending
            .invoke(
                key.operation().owner(),
                self.clock.sample().map_err(|_| stopped())?.monotonic,
            )
            .map_err(|_| stopped())?;
        let store = self.holder.ready()?;
        let bytes = if store.exists(name)? {
            Some(store.read(name)?)
        } else {
            None
        };
        let receipt = RecordReadReceipt {
            key,
            payload: bytes.as_ref().map(|b| command_record_digest(b)),
        };
        pending.observed(receipt).map_err(|_| stopped())?;
        self.current()?;
        pending
            .accept(
                key.operation().owner(),
                self.clock.sample().map_err(|_| stopped())?.monotonic,
            )
            .map_err(|_| stopped())?;

        Ok(bytes)
    }
    pub(in crate::wallet::session) fn write(&mut self, change: Change) -> Result<(), BrowserError> {
        self.current()?;
        let key = RecordKey::new(
            self.operation()?,
            self.phase()?,
            change.name.as_bytes(),
            change.expected,
            &change.payload,
        );
        let pending = PendingRecord::offered(key, self.source.portable_deadline);
        self.holder
            .apply_record(&self.source.token, self.clock, pending, change)
    }
}
type Action<T> = Box<dyn FnOnce(&mut Context<'_>) -> Result<T, BrowserError> + Send>;
enum Phase<T> {
    Queued(Action<T>),
    Running(native_task::Task<Result<T, BrowserError>>),
    Done,
}
pub(in crate::wallet::session) struct Job<T> {
    phase: Phase<T>,
    source: Arc<Source>,
}
impl<T: Send + 'static> Job<T> {
    pub(in crate::wallet::session) fn new(
        session: &BrowserTableSession,
        token: &ExecutionToken,
        deadline: NativeDeadline,
        action: impl FnOnce(&mut Context<'_>) -> Result<T, BrowserError> + Send + 'static,
    ) -> Result<Self, BrowserError> {
        token.check()?;
        let deadline = token.deadline().map_or(deadline, |d| d.intersect(deadline));
        let mut clock = NativeClock::new().map_err(|_| stopped())?;
        let portable_deadline = clock.deadline_at(deadline).map_err(|_| expired())?;
        let mut id = [0; 32];
        roundtable::entropy::fill(&mut id).map_err(|_| stopped())?;
        Ok(Self {
            phase: Phase::Queued(Box::new(action)),
            source: Arc::new(Source {
                holder: session.command_outcomes.clone(),
                state: session.inner.clone(),
                token: token.clone(),
                deadline,
                operation: OperationId::from_id(id).map_err(|_| stopped())?,
                clock: Mutex::new(clock),
                portable_deadline,
                stopped: std::sync::atomic::AtomicBool::new(false),
            }),
        })
    }
    /// Stop future admission without dropping an invoked worker's completion.
    pub(in crate::wallet::session) fn stop(&self) {
        self.source
            .stopped
            .store(true, std::sync::atomic::Ordering::Release);
    }
    pub(in crate::wallet::session) fn poll(&mut self) -> Poll<Result<T, BrowserError>> {
        let result = (|| match std::mem::replace(&mut self.phase, Phase::Done) {
            Phase::Queued(action) => {
                self.source.current()?;
                let ready = match self.source.holder.try_lock() {
                    Ok(mut holder) => match holder
                        .advance(&self.source.state)
                        .and_then(|()| holder.ready().map(|_| ()))
                    {
                        Ok(()) => true,
                        Err(BrowserError::Execution {
                            status: crate::wallet::BrowserExecutionStatus::Deferred,
                            ..
                        }) => false,
                        Err(error) => return Err(error),
                    },
                    Err(std::sync::TryLockError::WouldBlock) => false,
                    Err(error) => return Err(lock_error(error)),
                };
                if !ready {
                    self.phase = Phase::Queued(action);
                    return Ok(Poll::Pending);
                }
                let worker = match native_task::Reserved::new("command-record-job") {
                    Ok(worker) => worker,
                    Err(BrowserError::Execution {
                        status: crate::wallet::BrowserExecutionStatus::Limited,
                        ..
                    }) => {
                        self.phase = Phase::Queued(action);
                        return Ok(Poll::Pending);
                    }
                    Err(error) => return Err(error),
                };
                let source = self.source.clone();
                self.phase = Phase::Running(worker.start(move || run(source, action))?);
                Ok(Poll::Pending)
            }
            Phase::Running(mut task) => match task.poll() {
                Poll::Pending => {
                    self.phase = Phase::Running(task);
                    Ok(Poll::Pending)
                }
                Poll::Ready(result) => {
                    let value = result??;
                    self.source.current()?;
                    Ok(Poll::Ready(Ok(value)))
                }
            },
            Phase::Done => Err(invalid("command storage job already consumed")),
        })();
        match result {
            Ok(poll) => poll,
            Err(error) => Poll::Ready(Err(error)),
        }
    }
}
fn run<T>(source: Arc<Source>, action: Action<T>) -> Result<T, BrowserError> {
    let mut holder = loop {
        source.current()?;
        match source.holder.try_lock() {
            Ok(holder) => break holder,
            Err(std::sync::TryLockError::WouldBlock) => {
                crate::wallet::wait::pause(Duration::from_millis(5)).map_err(|_| expired())?;
            }
            Err(error) => return Err(lock_error(error)),
        }
    };
    holder.ready()?;
    let mut clock = source.clock.lock().map_err(|_| stopped())?;
    let mut context = Context {
        holder: &mut holder,
        source: &source,
        clock: &mut clock,
        next: EffectPhase::FIRST,
    };
    context.current()?;
    let value = action(&mut context)?;
    context.current()?;
    Ok(value)
}
