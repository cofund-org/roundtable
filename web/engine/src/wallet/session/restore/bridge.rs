//! Host-owned import handle. Borrowed inputs are consumed before returning; no
//! descriptor, custody blob or live continuation is exposed in public values.
use super::*;
use crate::wallet::BrowserExecutionHandle;
use std::{
    sync::atomic::{AtomicBool, Ordering},
    task::Poll,
};

pub use roundtable::runtime::installation::Outcome as BrowserTableRestoreOutcome;

pub struct BrowserTableRestoreJob {
    inner: Mutex<Option<Job>>,
    control: jobs::Control,
    finished: AtomicBool,
}

impl BrowserTableRestoreJob {
    /// Read bounded inputs under their original descriptor lifetimes. This
    /// constructor never starts installation; polling admits its first phase.

    pub fn new(
        home_directory: String,
        runtime_custody_file_descriptor: i32,
        archive_file_descriptor: i32,
        current_time_seconds: u64,
        execution: Arc<BrowserExecutionHandle>,
    ) -> Result<Arc<Self>, BrowserError> {
        let job = from_descriptors(
            home_directory,
            runtime_custody_file_descriptor,
            archive_file_descriptor,
            current_time_seconds,
            execution.token(),
        )?;
        let control = job.control();
        Ok(Arc::new(Self {
            inner: Mutex::new(Some(job)),
            control,
            finished: AtomicBool::new(false),
        }))
    }
    /// None is pending. A session can be delivered only once. Terminal worker
    /// errors are returned only after its invoked phase has been accounted.
    pub fn poll(&self) -> Result<Option<Arc<BrowserTableSession>>, BrowserError> {
        let mut inner = match self.inner.try_lock() {
            Ok(inner) => inner,
            Err(std::sync::TryLockError::WouldBlock) => return Ok(None),
            Err(std::sync::TryLockError::Poisoned(_)) => {
                self.control.cancel();
                return Err(BrowserError::Execution {
                    status: crate::wallet::BrowserExecutionStatus::NeedsReconcile,
                    details: "recovery controller is unavailable; preserve its installation".into(),
                });
            }
        };
        let job = inner
            .as_mut()
            .ok_or_else(|| invalid("recovery installation already consumed"))?;
        match job.poll() {
            Poll::Pending => Ok(None),
            Poll::Ready(result) => {
                // Drop the consumed sequence before declaring terminal. The
                // result/session may retain its own original opening work.
                inner.take();
                self.finished.store(true, Ordering::Release);
                result.map(Some)
            }
        }
    }
    pub fn cancel(&self) {
        self.control.cancel();
    }
    /// A diagnostic about this attempt, never an empty-home or signing proof.
    pub fn outcome(&self) -> Result<BrowserTableRestoreOutcome, BrowserError> {
        self.control.outcome()
    }
    pub fn is_finished(&self) -> bool {
        self.finished.load(Ordering::Acquire)
    }
}
impl Drop for BrowserTableRestoreJob {
    fn drop(&mut self) {
        self.control.cancel();
    }
}
