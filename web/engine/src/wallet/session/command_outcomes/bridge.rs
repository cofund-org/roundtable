//! One retained command and its original native session/review. Public values
//! never reconstruct this handle, and cancellation never mints a new owner.
use super::*;
use std::{
    sync::atomic::{AtomicBool, Ordering},
    task::Poll,
};

pub struct BrowserTableCommandJob {
    // Release the controller before its extra session lease.
    inner: Mutex<Option<execution::Job>>,
    session: Arc<BrowserTableSession>,
    canceled: Arc<AtomicBool>,
    finished: AtomicBool,
    now: u64,
    log: developer_log::DeveloperLogContext,
    started: Instant,
}

impl BrowserTableCommandJob {
    /// Capture the caller's exact request/review and existing execution binding.
    /// No command is admitted until poll. This constructor owns the session lend.

    pub fn new(
        session: Arc<BrowserTableSession>,
        operation_id: String,
        command: BrowserTableCommand,
        review: Option<Arc<BrowserTableReview>>,
        current_time_seconds: u64,
    ) -> Result<Arc<Self>, BrowserError> {
        valid_id(&operation_id)?;
        let log = session
            .developer_log()
            .with_operation(&BrowserTableOperationContext {
                operation_id: operation_id.clone(),
                parent_operation_id: None,
                root_operation_id: Some(operation_id.clone()),
                trigger: "user.command".into(),
            });
        let started = Instant::now();
        let construction = execution::Job::new(&session, operation_id, command.into(), review);
        if let Err(error) = &construction {
            record_bitcoin_failure(&log, "command.execute", None, started, error);
        }
        let job = construction?;
        let canceled = job.cancellation();
        Ok(Arc::new(Self {
            inner: Mutex::new(Some(job)),
            session,
            canceled,
            finished: AtomicBool::new(false),
            now: current_time_seconds,
            log,
            started,
        }))
    }
    /// None means pending. Return the original durable facts once, after invoked
    /// work drains. Errors never imply operation absence or authorize redispatch.
    pub fn poll(&self) -> Result<Option<BrowserTableCommandOutcome>, BrowserError> {
        let mut inner = match self.inner.try_lock() {
            Ok(inner) => inner,
            Err(std::sync::TryLockError::WouldBlock) => return Ok(None),
            Err(std::sync::TryLockError::Poisoned(_)) => {
                self.cancel();
                return Err(BrowserError::Execution {
                    status: crate::wallet::BrowserExecutionStatus::NeedsReconcile,
                    details: "command controller unavailable; retain original operation".into(),
                });
            }
        };
        let job = inner
            .as_mut()
            .ok_or_else(|| invalid("command result already consumed"))?;
        match job.poll_outcome(&self.session, self.now) {
            Poll::Pending => Ok(None),
            Poll::Ready(result) => {
                inner.take();
                self.finished.store(true, Ordering::Release);
                record_command_result(&self.log, self.started, &result);
                result.map(|value| Some(value.into()))
            }
        }
    }
    /// Stops only this request's future work. Other session operations keep their
    /// original binding. Already-invoked storage and result retention still drain.
    pub fn cancel(&self) {
        self.canceled.store(true, Ordering::Release);
    }
    pub fn is_finished(&self) -> bool {
        self.finished.load(Ordering::Acquire)
    }
}
impl Drop for BrowserTableCommandJob {
    fn drop(&mut self) {
        self.cancel();
    }
}
