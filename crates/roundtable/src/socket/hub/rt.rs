//! The relay hub's runtime: where its actors run and how they wait.
//!
//! The actors are the same futures on every platform. Natively they run on a
//! two-thread tokio runtime with tokio's timers. A browser worker has one
//! thread and its own event loop, so there they run as local tasks on that
//! loop and wait on the browser's timers. A browser timer cannot leave its
//! thread; this one keeps its callback in a table owned by the worker, and the
//! future holds only shared state, so the hub's futures stay `Send` as tokio
//! requires natively.

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use std::future::Future;

    pub(crate) use tokio::task::yield_now;
    pub(crate) use tokio::time::{interval, sleep, timeout};

    /// Two worker threads, timers and sockets.
    pub(crate) struct Runtime(tokio::runtime::Runtime);

    impl Runtime {
        pub(crate) fn new() -> std::io::Result<Self> {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_name("roundtable-relay")
                .enable_all()
                .build()
                .map(Self)
        }

        /// Run `task` until it finishes or the runtime is dropped.
        pub(crate) fn spawn(&self, task: impl Future<Output = ()> + Send + 'static) {
            drop(self.0.spawn(task));
        }

        #[cfg(test)]
        pub(crate) fn block_on<T>(&self, work: impl Future<Output = T>) -> T {
            self.0.block_on(work)
        }
    }
}
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use native::*;

#[cfg(target_arch = "wasm32")]
mod browser {
    use crate::clock::Instant;
    use futures_util::future::{AbortHandle, Abortable};
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeMap;
    use std::future::{poll_fn, Future};
    use std::pin::{pin, Pin};
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll, Waker};
    use std::time::Duration;
    use wasm_bindgen::prelude::*;

    #[wasm_bindgen]
    extern "C" {
        #[wasm_bindgen(js_name = setTimeout)]
        fn set_timeout(handler: &js_sys::Function, milliseconds: i32) -> i32;
        #[wasm_bindgen(js_name = clearTimeout)]
        fn clear_timeout(handle: i32);
    }

    thread_local! {
        /// Armed timers: their browser handle and callback, by timer number.
        static TIMERS: RefCell<BTreeMap<u64, (i32, Closure<dyn FnMut()>)>> =
            const { RefCell::new(BTreeMap::new()) };
        static NEXT_TIMER: Cell<u64> = const { Cell::new(0) };
    }

    #[derive(Default)]
    struct Fired {
        done: bool,
        waker: Option<Waker>,
    }

    /// Ready once `delay` has passed. The browser timer starts at the first poll
    /// and is cancelled if the future is dropped first.
    pub(crate) struct Sleep {
        delay: Duration,
        timer: Option<u64>,
        fired: Arc<Mutex<Fired>>,
    }

    pub(crate) fn sleep(delay: Duration) -> Sleep {
        Sleep {
            delay,
            timer: None,
            fired: Arc::default(),
        }
    }

    impl Future for Sleep {
        type Output = ();
        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
            let this = self.get_mut();
            {
                let mut fired = this.fired.lock().unwrap_or_else(|p| p.into_inner());
                if fired.done {
                    return Poll::Ready(());
                }
                fired.waker = Some(cx.waker().clone());
            }
            if this.timer.is_none() {
                let id = NEXT_TIMER.with(|next| {
                    let id = next.get();
                    next.set(id + 1);
                    id
                });
                let fired = this.fired.clone();
                let callback = Closure::<dyn FnMut()>::new(move || {
                    // Timer callbacks run from the event loop, never while the
                    // table is borrowed. Dropping the running callback here is
                    // deferred by wasm-bindgen until it returns.
                    TIMERS.with(|timers| timers.borrow_mut().remove(&id));
                    let waker = {
                        let mut fired = fired.lock().unwrap_or_else(|p| p.into_inner());
                        fired.done = true;
                        fired.waker.take()
                    };
                    if let Some(waker) = waker {
                        waker.wake();
                    }
                });
                let milliseconds = i32::try_from(this.delay.as_millis()).unwrap_or(i32::MAX);
                let handle = set_timeout(callback.as_ref().unchecked_ref(), milliseconds);
                TIMERS.with(|timers| timers.borrow_mut().insert(id, (handle, callback)));
                this.timer = Some(id);
            }
            Poll::Pending
        }
    }

    impl Drop for Sleep {
        fn drop(&mut self) {
            if let Some(id) = self.timer {
                if let Some((handle, _callback)) =
                    TIMERS.with(|timers| timers.borrow_mut().remove(&id))
                {
                    clear_timeout(handle);
                }
            }
        }
    }

    /// Give the worker's event loop a turn, so socket messages and timers that
    /// are waiting can run before this task continues.
    pub(crate) async fn yield_now() {
        sleep(Duration::ZERO).await;
    }

    /// `work` gave no answer within the limit.
    #[derive(Debug)]
    pub(crate) struct Elapsed;

    pub(crate) async fn timeout<T>(
        limit: Duration,
        work: impl Future<Output = T>,
    ) -> Result<T, Elapsed> {
        let mut work = pin!(work);
        let mut timer = sleep(limit);
        poll_fn(|cx| {
            if let Poll::Ready(value) = work.as_mut().poll(cx) {
                return Poll::Ready(Ok(value));
            }
            if Pin::new(&mut timer).poll(cx).is_ready() {
                return Poll::Ready(Err(Elapsed));
            }
            Poll::Pending
        })
        .await
    }

    /// Ticks every `period`, the first at once. Ticks missed while the task was
    /// busy are not made up.
    pub(crate) struct Interval {
        period: Duration,
        next: Instant,
    }

    pub(crate) fn interval(period: Duration) -> Interval {
        Interval {
            period,
            next: Instant::now(),
        }
    }

    impl Interval {
        pub(crate) async fn tick(&mut self) -> Instant {
            let now = Instant::now();
            if now < self.next {
                sleep(self.next.saturating_duration_since(now)).await;
            }
            let ticked = Instant::now();
            self.next = ticked + self.period;
            ticked
        }
    }

    /// Local tasks on the worker's event loop. Dropping the runtime stops them,
    /// as dropping tokio's does.
    pub(crate) struct Runtime {
        tasks: Arc<Mutex<BTreeMap<u64, AbortHandle>>>,
        next: Mutex<u64>,
    }

    impl Runtime {
        pub(crate) fn new() -> std::io::Result<Self> {
            Ok(Self {
                tasks: Arc::default(),
                next: Mutex::new(0),
            })
        }

        pub(crate) fn spawn(&self, task: impl Future<Output = ()> + Send + 'static) {
            let (handle, registration) = AbortHandle::new_pair();
            let id = {
                let mut next = self.next.lock().unwrap_or_else(|p| p.into_inner());
                *next += 1;
                *next
            };
            self.tasks
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(id, handle);
            let tasks = self.tasks.clone();
            wasm_bindgen_futures::spawn_local(async move {
                let _ = Abortable::new(task, registration).await;
                tasks.lock().unwrap_or_else(|p| p.into_inner()).remove(&id);
            });
        }
    }

    impl Drop for Runtime {
        fn drop(&mut self) {
            let tasks = std::mem::take(&mut *self.tasks.lock().unwrap_or_else(|p| p.into_inner()));
            for handle in tasks.into_values() {
                handle.abort();
            }
        }
    }
}
#[cfg(target_arch = "wasm32")]
pub(crate) use browser::*;
