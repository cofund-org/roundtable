//! Pauses in polling loops, one rule per kind of wait.
//!
//! Natively both calls sleep, exactly as the loops always have. A browser
//! worker has one thread and cannot sleep, so there:
//!
//! - [`again`] runs the work handed to workers so far (`crate::wallet::native_task`)
//!   and returns. It is only for loops waiting on work this session has
//!   already handed to its own workers, and only once every lock that work
//!   takes has been released, as it must be natively for the work to proceed.
//! - [`pause`] reports [`Spent`]. It is for everything else: relay traffic,
//!   which the worker's event loop delivers between calls; another job's lease
//!   or a full worker pool, which only a later call can change; a lock that
//!   only this thread could be holding. A loop that has done nothing
//!   irreversible yet then hands its untouched input back to its owner, which
//!   tries again at its next poll under the same deadline. After its first
//!   side effect, a `Spent` ends the loop as a spent budget, as a native
//!   deadline would.
//!
//! Which of the two a wait for this session's protocol storage is, is named by
//! `SessionState::storage_wait` (`session/storage_wait.rs`).

use std::time::Duration;

/// A browser could not wait: the caller's budget counts as spent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Spent;

/// Wait before polling work that advances when polled.
pub(crate) fn again(duration: Duration) {
    {
        let _ = duration;
        crate::wallet::native_task::run_ready();
    }
}

/// Wait for something that only changes after this call returns.
///
/// # Errors
/// [`Spent`] in a browser, where nothing can change while this thread waits.
#[cfg_attr(test, track_caller)]
pub(crate) fn pause(duration: Duration) -> Result<(), Spent> {
    {
        let _ = duration;
        Err(Spent)
    }
}

/// A spent budget is the native deadline's error: the same status, so callers
/// and the app treat it exactly as a budget that ran out while waiting.
impl From<Spent> for crate::wallet::BrowserError {
    fn from(_: Spent) -> Self {
        crate::wallet::network_runtime::ExecutionError::Deadline.into()
    }
}
