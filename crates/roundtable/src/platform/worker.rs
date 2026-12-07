//! A worker that takes one request at a time and hands back each result: the
//! journal writer and the nonce domain reader.
//!
//! Natively the worker is a thread fed through one-slot channels, so the caller
//! can return to its host while the file write or read runs. The browser build
//! has no threads (`wasm32-unknown-unknown` without shared memory), so the work
//! runs when the request is sent and its result waits in the slot. That is one
//! of the orders the native thread already allows: the thread finishing before
//! the caller first looks. Callers poll for the result the same way on every
//! platform.

pub use std::sync::mpsc::TryRecvError;

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use super::TryRecvError;
    use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
    use std::thread::{self, JoinHandle};

    /// The sending half: one request may wait while the worker is busy.
    pub struct Requests<C>(SyncSender<C>);
    /// The receiving half: one result may wait until it is taken.
    pub struct Results<R> {
        receive: Receiver<R>,
        #[cfg_attr(not(any(test, feature = "test-support")), allow(dead_code))]
        thread: JoinHandle<()>,
    }

    /// Start a worker that runs `work` on each request, in order. It ends when
    /// the requests half is dropped or nobody can take a result any more.
    pub fn start<C, R>(
        name: &str,
        mut work: impl FnMut(C) -> R + Send + 'static,
    ) -> std::io::Result<(Requests<C>, Results<R>)>
    where
        C: Send + 'static,
        R: Send + 'static,
    {
        let (send, requests) = sync_channel::<C>(1);
        let (done, receive) = sync_channel::<R>(1);
        let thread = thread::Builder::new().name(name.into()).spawn(move || {
            while let Ok(request) = requests.recv() {
                if done.send(work(request)).is_err() {
                    break;
                }
            }
        })?;
        Ok((Requests(send), Results { receive, thread }))
    }

    impl<C> Requests<C> {
        /// Hand over a request without waiting; refused while the slot is full
        /// or the worker has ended.
        pub fn try_send(&self, request: C) -> Result<(), C> {
            self.0.try_send(request).map_err(|error| match error {
                std::sync::mpsc::TrySendError::Full(request)
                | std::sync::mpsc::TrySendError::Disconnected(request) => request,
            })
        }
    }

    impl<R> Results<R> {
        /// Take a finished result without waiting.
        pub fn try_recv(&self) -> Result<R, TryRecvError> {
            self.receive.try_recv()
        }

        /// The worker thread, for tests that check which thread ran the work.
        #[cfg(any(test, feature = "test-support"))]
        pub fn thread_id(&self) -> thread::ThreadId {
            self.thread.thread().id()
        }
    }
}
#[cfg(not(target_arch = "wasm32"))]
pub use native::*;

#[cfg(target_arch = "wasm32")]
mod browser {
    use super::TryRecvError;
    use std::sync::{Arc, Mutex};

    type Work<C> = Box<dyn FnMut(C) -> Result<(), C> + Send>;

    /// The sending half. Sending runs the work at once.
    pub struct Requests<C>(Mutex<Work<C>>);
    /// The receiving half: the one finished result, until it is taken.
    pub struct Results<R>(Arc<Mutex<Option<R>>>);

    /// Keep `work` to run on each request as it is sent. Results are taken in
    /// the order the requests were sent; a request is refused while an earlier
    /// result is still waiting, as callers keep one in flight.
    pub fn start<C, R>(
        _name: &str,
        mut work: impl FnMut(C) -> R + Send + 'static,
    ) -> std::io::Result<(Requests<C>, Results<R>)>
    where
        C: Send + 'static,
        R: Send + 'static,
    {
        let slot = Arc::new(Mutex::new(None));
        let done = slot.clone();
        let run: Work<C> = Box::new(move |request| {
            if done.lock().unwrap_or_else(|p| p.into_inner()).is_some() {
                return Err(request);
            }
            let result = work(request);
            *done.lock().unwrap_or_else(|p| p.into_inner()) = Some(result);
            Ok(())
        });
        Ok((Requests(Mutex::new(run)), Results(slot)))
    }

    impl<C> Requests<C> {
        /// Queue work without blocking, returning the request if the queue is full.
        pub fn try_send(&self, request: C) -> Result<(), C> {
            (self.0.lock().unwrap_or_else(|p| p.into_inner()))(request)
        }
    }

    impl<R> Results<R> {
        /// The finished result; once the requests half is gone and nothing is
        /// waiting, the worker has ended.
        pub fn try_recv(&self) -> Result<R, TryRecvError> {
            let mut slot = self.0.lock().unwrap_or_else(|p| p.into_inner());
            match slot.take() {
                Some(result) => Ok(result),
                None if Arc::strong_count(&self.0) == 1 => Err(TryRecvError::Disconnected),
                None => Err(TryRecvError::Empty),
            }
        }
    }
}
#[cfg(target_arch = "wasm32")]
pub use browser::*;

#[cfg(test)]
mod tests {
    use super::*;

    fn wait<R>(results: &Results<R>) -> Result<R, TryRecvError> {
        let until = crate::clock::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            match results.try_recv() {
                Err(TryRecvError::Empty) if crate::clock::Instant::now() < until => {
                    std::thread::yield_now()
                }
                other => return other,
            }
        }
    }

    #[test]
    fn results_come_back_in_order_and_the_worker_ends_with_its_requests() {
        let (requests, results) = start("worker-test", |n: u32| n * 2).unwrap();
        assert!(matches!(results.try_recv(), Err(TryRecvError::Empty)));
        for n in 1..=3 {
            assert!(requests.try_send(n).is_ok());
            assert_eq!(wait(&results), Ok(n * 2));
        }
        drop(requests);
        assert_eq!(wait(&results), Err(TryRecvError::Disconnected));
    }

    #[test]
    fn work_drops_with_the_worker() {
        let held = std::sync::Arc::new(());
        let kept = held.clone();
        let (requests, results) = start("worker-test", move |()| {
            let _ = &kept;
        })
        .unwrap();
        assert_eq!(std::sync::Arc::strong_count(&held), 2);
        drop(requests);
        assert_eq!(wait(&results), Err(TryRecvError::Disconnected));
        let until = crate::clock::Instant::now() + std::time::Duration::from_secs(5);
        while std::sync::Arc::strong_count(&held) != 1 {
            assert!(crate::clock::Instant::now() < until);
            std::thread::yield_now();
        }
    }
}
