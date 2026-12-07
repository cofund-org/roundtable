//! Conflated native-to-host notification; callbacks never run on a relay actor.
use super::BrowserError;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};

pub trait BrowserTableRelayWakeListener: Send + Sync {
    fn on_relay_work(&self, owner_epoch: u64, revision: u64);
}

pub struct BrowserTableRelayWakeSubscription {
    active: Arc<AtomicBool>,
    registration: Mutex<Option<roundtable::socket::hub::WakeRegistration>>,
}

impl BrowserTableRelayWakeSubscription {
    pub fn new(
        owner_epoch: u64,
        listener: Box<dyn BrowserTableRelayWakeListener>,
    ) -> Result<Arc<Self>, BrowserError> {
        let active = Arc::new(AtomicBool::new(true));
        let current = active.clone();
        let listener: Arc<dyn BrowserTableRelayWakeListener> = Arc::from(listener);
        let hub = roundtable::socket::hub::SharedRelayHub::process()
            .map_err(|_| super::invalid("relay service unavailable"))?;
        let registration = hub.set_wake_callback(Arc::new(move |revision| {
            if current.load(Ordering::Acquire) {
                listener.on_relay_work(owner_epoch, revision);
            }
        }));
        Ok(Arc::new(Self {
            active,
            registration: Mutex::new(Some(registration)),
        }))
    }
    /// Revoke before host child tasks are drained. Idempotent and epoch-safe.
    pub fn unsubscribe(&self) {
        self.active.store(false, Ordering::Release);
        if let Ok(mut registration) = self.registration.lock() {
            registration.take();
        }
    }
}
impl Drop for BrowserTableRelayWakeSubscription {
    fn drop(&mut self) {
        self.active.store(false, Ordering::Release);
    }
}
