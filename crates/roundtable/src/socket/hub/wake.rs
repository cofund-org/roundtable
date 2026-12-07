//! A single bounded callback bridge keeps application code off relay reactors.
//!
//! Natively the bridge is one thread that delivers each wake-up. The browser
//! has no threads; there a wake-up is delivered on a later turn of the worker's
//! event loop, never inside the hub's own task. Either way at most one delivery
//! is pending and it reports the latest revision.

#[cfg(not(target_arch = "wasm32"))]
use std::sync::mpsc;
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc, Mutex, Weak,
};
pub(crate) type Callback = Arc<dyn Fn(u64) + Send + Sync>;
struct State {
    stopped: AtomicBool,
    #[cfg(not(target_arch = "wasm32"))]
    worker: Mutex<Option<std::thread::JoinHandle<()>>>,
    #[cfg(target_arch = "wasm32")]
    scheduled: AtomicBool,
    next: AtomicU64,
    revision: AtomicU64,
    listener: Mutex<Option<(u64, Callback)>>,
}
impl State {
    fn new() -> Self {
        Self {
            stopped: AtomicBool::new(false),
            #[cfg(not(target_arch = "wasm32"))]
            worker: Mutex::new(None),
            #[cfg(target_arch = "wasm32")]
            scheduled: AtomicBool::new(false),
            next: AtomicU64::new(1),
            revision: AtomicU64::new(0),
            listener: Mutex::new(None),
        }
    }
    /// Call the current listener with the latest revision.
    fn deliver(&self) {
        let listener = self
            .listener
            .lock()
            .ok()
            .and_then(|value| value.as_ref().map(|(_, callback)| callback.clone()));
        let revision = self.revision.load(Ordering::Acquire);
        if let Some(listener) = listener {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| listener(revision)));
        }
    }
}
#[derive(Clone)]
pub(crate) struct WakeBridge {
    #[cfg(not(target_arch = "wasm32"))]
    sender: mpsc::SyncSender<()>,
    state: Arc<State>,
}
#[cfg(not(target_arch = "wasm32"))]
impl WakeBridge {
    pub fn new() -> std::io::Result<Self> {
        let (sender, receiver) = mpsc::sync_channel(1);
        let state = Arc::new(State::new());
        let receiving = state.clone();
        let worker = std::thread::Builder::new()
            .name("roundtable-relay-wake".into())
            .spawn(move || {
                while receiver.recv().is_ok() {
                    if receiving.stopped.load(Ordering::Acquire) {
                        break;
                    }
                    receiving.deliver();
                }
            })?;
        *state.worker.lock().unwrap() = Some(worker);
        Ok(Self { sender, state })
    }
    pub fn join_retirement(self) {
        self.stop();
        let _ = self.sender.try_send(());
        let worker = self
            .state
            .worker
            .lock()
            .ok()
            .and_then(|mut worker| worker.take());
        if let Some(worker) = worker {
            let _ = worker.join();
        }
    }
    pub fn notify(&self) {
        self.state.revision.fetch_add(1, Ordering::AcqRel);
        let _ = self.sender.try_send(());
    }
}
#[cfg(target_arch = "wasm32")]
impl WakeBridge {
    pub fn new() -> std::io::Result<Self> {
        Ok(Self {
            state: Arc::new(State::new()),
        })
    }
    /// A delivery already scheduled sees the stop and does nothing.
    pub fn join_retirement(self) {
        self.stop();
    }
    pub fn notify(&self) {
        self.state.revision.fetch_add(1, Ordering::AcqRel);
        if self.state.scheduled.swap(true, Ordering::AcqRel) {
            return;
        }
        let state = self.state.clone();
        wasm_bindgen_futures::spawn_local(async move {
            super::rt::yield_now().await;
            state.scheduled.store(false, Ordering::Release);
            if !state.stopped.load(Ordering::Acquire) {
                state.deliver();
            }
        });
    }
}
impl WakeBridge {
    fn stop(&self) {
        self.state.stopped.store(true, Ordering::Release);
        if let Ok(mut listener) = self.state.listener.lock() {
            *listener = None;
        }
    }
    pub fn install(&self, callback: Callback) -> WakeRegistration {
        let id = self.state.next.fetch_add(1, Ordering::AcqRel);
        if let Ok(mut listener) = self.state.listener.lock() {
            *listener = Some((id, callback));
        }
        self.notify();
        WakeRegistration {
            state: Arc::downgrade(&self.state),
            id,
        }
    }
}
/// Dropping an old registration cannot remove a newer host incarnation.
pub struct WakeRegistration {
    state: Weak<State>,
    id: u64,
}
impl Drop for WakeRegistration {
    fn drop(&mut self) {
        if let Some(state) = self.state.upgrade() {
            if let Ok(mut listener) = state.listener.lock() {
                if listener.as_ref().is_some_and(|(id, _)| *id == self.id) {
                    *listener = None;
                }
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn obsolete_unregistration_does_not_remove_replacement() {
        let bridge = WakeBridge::new().unwrap();
        let old = bridge.install(Arc::new(|_| {}));
        let (send, receive) = mpsc::sync_channel(8);
        let current = bridge.install(Arc::new(move |revision| {
            let _ = send.try_send(revision);
        }));
        drop(old);
        bridge.notify();
        assert!(receive
            .recv_timeout(std::time::Duration::from_secs(2))
            .is_ok());
        drop(current);
        assert!(bridge.state.listener.lock().unwrap().is_none());
    }
}
