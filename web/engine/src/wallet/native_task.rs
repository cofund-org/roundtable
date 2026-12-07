//! Bounded native effects. Polling never waits for the worker or its I/O.
//!
//! Dropping a handle does not cancel an invoked effect or release its process
//! slot. The worker owns that slot until it exits, including on panic. Owners
//! must retain their handle while an effect has a completion obligation.
//!
//! A browser worker has no threads. There an effect is queued when it is
//! started and runs either when its owner waits for it (`Task::wait`, or a
//! polling loop's `crate::wallet::wait::again`) or once the current binding call has
//! returned, from the worker's event loop. Those are the points at which a
//! native effect's locks are free: an owner that waits holds nothing the
//! effect takes, or natively both would block, and between calls no binding
//! lock is held. A polled effect does not run, since its poller may hold the
//! session lock the effect takes. A dropped handle's effect still runs, as an
//! invoked native effect still completes. The pool limits are the same.
use crate::wallet::{BrowserError, BrowserExecutionStatus};
use std::{
    sync::atomic::{AtomicUsize, Ordering},
    task::Poll,
};

const MAX_TASKS: usize = 8;
static ACTIVE: AtomicUsize = AtomicUsize::new(0);
const MAX_COMPLETIONS: usize = 4;
static COMPLETIONS: AtomicUsize = AtomicUsize::new(0);

struct Slot(&'static AtomicUsize);
impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}
impl Slot {
    fn acquire(counter: &'static AtomicUsize, limit: usize) -> Result<Self, BrowserError> {
        counter
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < limit).then_some(n + 1)
            })
            .map_err(|_| BrowserError::Execution {
                status: BrowserExecutionStatus::Limited,
                details: "native effect workers are busy".into(),
            })?;
        Ok(Self(counter))
    }
}

/// The browser's effects run when their owner waits for them, or once the
/// current binding call has returned, from the worker's event loop.

mod browser {
    use super::Slot;
    use std::cell::{Cell, RefCell};
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    pub(super) struct Shared<T> {
        pub(super) effect: Option<(Box<dyn FnOnce() -> T + Send>, Slot)>,
        pub(super) result: Option<T>,
    }
    pub(super) trait Run {
        fn run(&self);
    }
    impl<T: Send + 'static> Run for Mutex<Shared<T>> {
        /// Run the effect once, with no lock held while it runs.
        fn run(&self) {
            let taken = self.lock().ok().and_then(|mut shared| shared.effect.take());
            if let Some((effect, slot)) = taken {
                let value = effect();
                drop(slot);
                if let Ok(mut shared) = self.lock() {
                    shared.result = Some(value);
                }
            }
        }
    }
    thread_local! {
        static READY: RefCell<VecDeque<Arc<dyn Run>>> = const { RefCell::new(VecDeque::new()) };
        static SCHEDULED: Cell<bool> = const { Cell::new(false) };
    }
    /// Queue an effect, and make sure the queue is run after this call.
    pub(super) fn schedule(job: Arc<dyn Run>) {
        READY.with(|ready| ready.borrow_mut().push_back(job));
        if !SCHEDULED.with(|scheduled| scheduled.replace(true)) {
            wasm_bindgen_futures::spawn_local(async {
                SCHEDULED.with(|scheduled| scheduled.set(false));
                run_ready();
            });
        }
    }
    /// Run every queued effect, including any they queue.
    pub(crate) fn run_ready() {
        while let Some(job) = READY.with(|ready| ready.borrow_mut().pop_front()) {
            job.run();
        }
    }
    pub(super) fn queued() -> bool {
        READY.with(|ready| !ready.borrow().is_empty())
    }
}
/// Whether effects are waiting for this thread to run them: in a browser, work
/// `crate::wallet::wait::again` would run now, freeing the pool slots it holds.
/// Natively effects run on their own threads, so none waits on this one.
pub(crate) fn queued() -> bool {
    {
        browser::queued()
    }
}
/// Let every effect handed to a worker so far run, as native workers do while
/// their owner waits (`crate::wallet::wait::again`). Callers hold none of the locks
/// those effects take: natively the workers would block on them.
pub(crate) use browser::run_ready;

/// The browser's effect. It is queued when started; see `browser`.

pub(crate) struct Task<T>(Option<std::sync::Arc<std::sync::Mutex<browser::Shared<T>>>>);

/// The browser's reservation holds its pool slot until the effect runs.

pub(crate) struct Reserved<T> {
    slot: Slot,
    _effect: std::marker::PhantomData<fn() -> T>,
}

impl<T: Send + 'static> Reserved<T> {
    pub(crate) fn new(name: &str) -> Result<Self, BrowserError> {
        let _ = name;
        Ok(Self {
            slot: Slot::acquire(&COMPLETIONS, MAX_COMPLETIONS)?,
            _effect: std::marker::PhantomData,
        })
    }
    pub(crate) fn start(
        self,
        effect: impl FnOnce() -> T + Send + 'static,
    ) -> Result<Task<T>, BrowserError> {
        Ok(Task::queue(Box::new(effect), self.slot))
    }
}

impl<T: Send + 'static> Task<T> {
    fn queue(effect: Box<dyn FnOnce() -> T + Send>, slot: Slot) -> Self {
        let shared = std::sync::Arc::new(std::sync::Mutex::new(browser::Shared {
            effect: Some((effect, slot)),
            result: None,
        }));
        browser::schedule(shared.clone());
        Self(Some(shared))
    }

    pub(crate) fn spawn(
        name: &str,
        effect: impl FnOnce() -> T + Send + 'static,
    ) -> Result<Self, BrowserError> {
        let _ = name;
        let slot = Slot::acquire(&ACTIVE, MAX_TASKS)?;
        Ok(Self::queue(Box::new(effect), slot))
    }

    /// Metadata only. Does not run the effect or consume its result.
    pub(crate) fn is_finished(&self) -> bool {
        self.0
            .as_ref()
            .is_none_or(|shared| shared.lock().map_or(true, |shared| shared.result.is_some()))
    }

    pub(crate) fn poll(&mut self) -> Poll<Result<T, BrowserError>> {
        let Some(shared) = &self.0 else {
            return Poll::Ready(Err(BrowserError::internal("effect already consumed")));
        };
        let result = shared
            .lock()
            .map_err(|_| BrowserError::internal("native effect worker failed"))
            .map(|mut shared| shared.result.take());
        match result {
            Ok(Some(value)) => {
                self.0 = None;
                Poll::Ready(Ok(value))
            }
            Ok(None) => Poll::Pending,
            Err(error) => {
                self.0 = None;
                Poll::Ready(Err(error))
            }
        }
    }

    /// Waiting lets the effect run now: a waiting owner holds nothing it needs.
    pub(crate) fn wait(mut self) -> Result<T, BrowserError> {
        if let Some(shared) = &self.0 {
            browser::Run::run(&**shared);
        }
        match self.poll() {
            Poll::Ready(result) => result,
            Poll::Pending => Err(BrowserError::internal("native effect worker failed")),
        }
    }
}
