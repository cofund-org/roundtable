//! Restartable process ownership; a replacement cannot overlap a retiring hub.
use super::{HubError, SharedRelayHub};
use std::sync::{Arc, Mutex, OnceLock};

/// Process transport lifecycle, independent of individual relay connectivity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProcessPhase {
    /// No runtime or retiring transport worker remains.
    Stopped,
    /// A generation accepts explicitly authorized logical scopes.
    Running,
    /// Admission is fenced; handles and workers are still retiring.
    Stopping,
}
/// Lifecycle observation; obtaining it cannot construct or restart transport.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProcessStatus {
    /// Current lifecycle phase.
    pub phase: ProcessPhase,
    /// Monotonic incarnation, unchanged throughout retirement.
    pub generation: u64,
}
enum State {
    Stopped,
    Running(Arc<SharedRelayHub>),
    Stopping,
}
struct Registry {
    generation: u64,
    state: State,
}
static PROCESS: OnceLock<Arc<Mutex<Registry>>> = OnceLock::new();
fn registry() -> &'static Arc<Mutex<Registry>> {
    PROCESS.get_or_init(|| {
        Arc::new(Mutex::new(Registry {
            generation: 0,
            state: State::Stopped,
        }))
    })
}
impl Registry {
    fn status(&self) -> ProcessStatus {
        ProcessStatus {
            generation: self.generation,
            phase: match self.state {
                State::Stopped => ProcessPhase::Stopped,
                State::Running(_) => ProcessPhase::Running,
                State::Stopping => ProcessPhase::Stopping,
            },
        }
    }
}
pub(super) fn process(create: bool) -> Result<Arc<SharedRelayHub>, HubError> {
    let mut slot = registry().try_lock().map_err(|_| HubError::Deferred)?;
    match &slot.state {
        State::Running(hub) => return Ok(hub.clone()),
        State::Stopping => return Err(HubError::Deferred),
        _ => {}
    }
    if !create {
        return Err(HubError::Deferred);
    }
    let hub = SharedRelayHub::create()?;
    slot.generation = slot.generation.checked_add(1).ok_or(HubError::Capacity)?;
    slot.state = State::Running(hub.clone());
    Ok(hub)
}
/// A host route or sleep signal for the running transport. Admission defers
/// when the registry is busy because it can be asked again; a signal cannot,
/// so this waits. A stopping transport has already fenced every owner.
pub(super) fn invalidate_network() {
    invalidate_registry(registry());
}
fn invalidate_registry(registry: &Mutex<Registry>) {
    let running = match &registry.lock().unwrap_or_else(|e| e.into_inner()).state {
        State::Running(hub) => Some(hub.clone()),
        _ => None,
    };
    // The signal itself runs without the registry.
    if let Some(hub) = running {
        hub.invalidate_network();
    }
}
pub(super) fn status() -> ProcessStatus {
    registry()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .status()
}
pub(super) fn stop() -> ProcessStatus {
    stop_registry(registry().clone())
}
fn stop_registry(registry: Arc<Mutex<Registry>>) -> ProcessStatus {
    let mut slot = registry.lock().unwrap_or_else(|e| e.into_inner());
    if !matches!(slot.state, State::Running(_)) {
        return slot.status();
    }
    let State::Running(hub) = std::mem::replace(&mut slot.state, State::Stopping) else {
        unreachable!()
    };
    hub.revoke();
    let status = slot.status();
    let generation = slot.generation;
    let retired = registry.clone();
    retire(hub, move || {
        let mut slot = retired.lock().unwrap_or_else(|e| e.into_inner());
        if slot.generation == generation && matches!(slot.state, State::Stopping) {
            slot.state = State::Stopped;
        }
    });
    status
}

const RETIRE_POLL: std::time::Duration = std::time::Duration::from_millis(10);

/// Wait until every other handle to `hub` is gone, retire it, wait until its
/// admitted pages have released their memory, then run `finish`. Reaping may
/// wait for uncancellable OS DNS and user-held old handles, so it is never
/// performed on a reactor, callback, UI or native caller thread.
#[cfg(not(target_arch = "wasm32"))]
fn retire(hub: Arc<SharedRelayHub>, finish: impl FnOnce() + Send + 'static) {
    let held = Arc::new(Mutex::new(Some(hub)));
    let for_thread = held.clone();
    if std::thread::Builder::new()
        .name("roundtable-relay-retire".into())
        .spawn(move || {
            let mut hub = for_thread
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
                .expect("retirement owner");
            let memory = loop {
                if Arc::strong_count(&hub) == 1 {
                    match Arc::try_unwrap(hub) {
                        Ok(hub) => break hub.retire(),
                        Err(held) => hub = held,
                    }
                }
                std::thread::sleep(RETIRE_POLL);
            };
            while memory.used().0 != 0 {
                std::thread::sleep(RETIRE_POLL);
            }
            finish();
        })
        .is_err()
    {
        // Keep resources retained and admission fenced on thread exhaustion.
        // This rare local failure must not claim that retirement completed.
        std::mem::forget(held);
    }
}

/// The browser has no threads: the same steps run as a task on the worker's
/// event loop, waiting on its timers.
#[cfg(target_arch = "wasm32")]
fn retire(mut hub: Arc<SharedRelayHub>, finish: impl FnOnce() + Send + 'static) {
    wasm_bindgen_futures::spawn_local(async move {
        let memory = loop {
            if Arc::strong_count(&hub) == 1 {
                match Arc::try_unwrap(hub) {
                    Ok(hub) => break hub.retire(),
                    Err(held) => hub = held,
                }
            }
            super::rt::sleep(RETIRE_POLL).await;
        };
        while memory.used().0 != 0 {
            super::rt::sleep(RETIRE_POLL).await;
        }
        finish();
    });
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::socket::{
        grammar::{self, SubscriptionId},
        seams::RequestPurpose,
    };
    use std::time::Duration;
    #[test]
    fn stop_remains_pending_until_old_handles_drop_then_joins_workers() {
        let hub = SharedRelayHub::create().unwrap();
        let registry = Arc::new(Mutex::new(Registry {
            generation: 7,
            state: State::Running(hub.clone()),
        }));
        assert_eq!(
            stop_registry(registry.clone()).phase,
            ProcessPhase::Stopping
        );
        assert!(hub
            .attach("ws://127.0.0.1:9", super::super::Authority::adopted())
            .is_err());
        assert_eq!(
            registry.lock().unwrap().status().phase,
            ProcessPhase::Stopping
        );
        drop(hub);
        let until =
            crate::elapsed::Deadline::after(std::time::Duration::from_secs(3)).unwrap();
        while registry.lock().unwrap().status().phase != ProcessPhase::Stopped {
            assert!(until.remaining().is_ok());
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(registry.lock().unwrap().generation, 7);
    }

    #[test]
    fn network_signal_waits_for_a_busy_registry_and_never_constructs_a_transport() {
        let hub = SharedRelayHub::create().unwrap();
        let registry = Arc::new(Mutex::new(Registry {
            generation: 7,
            state: State::Running(hub.clone()),
        }));
        // Admission is in progress elsewhere. The signal must not be dropped.
        let busy = registry.lock().unwrap();
        let signal = {
            let registry = registry.clone();
            std::thread::spawn(move || invalidate_registry(&registry))
        };
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(hub.test_network_epoch(), 0);
        drop(busy);
        signal.join().unwrap();
        assert_ne!(hub.test_network_epoch(), 0);
        hub.revoke();

        for state in [State::Stopped, State::Stopping] {
            let idle = Mutex::new(Registry {
                generation: 7,
                state,
            });
            invalidate_registry(&idle);
            assert!(!matches!(idle.lock().unwrap().state, State::Running(_)));
        }
    }

    #[test]
    fn stop_waits_for_received_page_and_credit_after_ports_and_hub_handles_drop() {
        let server = super::super::adversarial_tests::Server::start(false);
        let hub = SharedRelayHub::create().unwrap();
        let port = hub
            .attach(&server.url, super::super::Authority::adopted())
            .unwrap();
        let until = crate::elapsed::Deadline::after(Duration::from_secs(5)).unwrap();
        let ticket = port
            .control_request(
                &grammar::build_req(SubscriptionId::from_random([61; 16]), "{\"limit\":1}"),
                until,
                RequestPurpose::Finite,
            )
            .unwrap();
        let envelope = loop {
            match port.drain(8) {
                Ok(mut received) if !received.is_empty() => break received.remove(0),
                Ok(_) | Err(super::super::HubError::Deferred) => {}
                Err(error) => panic!("unexpected receive failure: {error:?}"),
            }
            assert!(
                until.remaining().is_ok(),
                "credited loopback response missing"
            );
            std::thread::sleep(Duration::from_millis(2));
        };
        assert!(matches!(
            grammar::parse(envelope.as_bytes()),
            Ok(grammar::RelayMessage::Eose(_))
        ));
        let credit = envelope.clone().into_credit();
        assert!(credit.page_identity().is_some());
        credit.committed();
        assert_eq!(
            credit.page_state(),
            Some(super::super::PageState::Committed)
        );
        let registry = Arc::new(Mutex::new(Registry {
            generation: 8,
            state: State::Running(hub.clone()),
        }));
        let former_hub = Arc::downgrade(&hub);
        assert_eq!(
            stop_registry(registry.clone()).phase,
            ProcessPhase::Stopping
        );
        drop(ticket);
        drop(port);
        drop(hub);
        // Ensure the reaper passed its Arc-handle gate. Only the actual page
        // allocation, not a hidden ScopePort/hub clone, holds this retirement.
        while former_hub.upgrade().is_some() {
            assert!(until.remaining().is_ok(), "hub handles did not retire");
            std::thread::sleep(Duration::from_millis(2));
        }
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(
            registry.lock().unwrap().status().phase,
            ProcessPhase::Stopping
        );
        assert!(!envelope.as_bytes().is_empty());
        drop(envelope);
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(
            registry.lock().unwrap().status().phase,
            ProcessPhase::Stopping,
            "committing/dropping raw bytes cannot free a surviving credit clone"
        );
        drop(credit);
        while registry.lock().unwrap().status().phase != ProcessPhase::Stopped {
            assert!(
                until.remaining().is_ok(),
                "last retained credit failed to release retirement"
            );
            std::thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(registry.lock().unwrap().generation, 8);
    }
}
