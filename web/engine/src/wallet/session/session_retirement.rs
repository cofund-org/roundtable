//! Process-wide completion ownership survives UI and factory destruction.
use super::BrowserError;
use roundtable::table::member::{TallySessionRefusal, TallySessionRegistry};
use std::{
    path::Path,
    sync::{Mutex, OnceLock},
};

pub(super) type Permit = roundtable::table::member::TallySessionPermit;
pub(super) type OwnedMember = roundtable::table::member::TallyOwnedMember;

static REGISTRY: OnceLock<Mutex<Option<TallySessionRegistry>>> = OnceLock::new();

/// Finish the saved writes of retired sessions. Natively the registry's thread
/// does this; the browser's host calls it from its loop (`crate::wallet::browser_host`).

pub(crate) fn finish_retired() {
    let registry = REGISTRY
        .get()
        .and_then(|slot| slot.lock().ok().and_then(|slot| slot.clone()));
    if let Some(registry) = registry {
        registry.finish_retired();
    }
}

pub(super) fn claim(home: &Path) -> Result<Permit, BrowserError> {
    let registry = {
        let mut slot = REGISTRY
            .get_or_init(Default::default)
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if slot.is_none() {
            *slot =
                Some(TallySessionRegistry::new().map_err(|_| {
                    BrowserError::internal("Wallet completion service is unavailable")
                })?);
        }
        slot.as_ref().expect("initialized registry").clone()
    };
    registry
        .claim(home)
        .map_err(|refusal| BrowserError::Execution {
            status: crate::wallet::BrowserExecutionStatus::Deferred,
            details: match refusal {
                TallySessionRefusal::Busy => {
                    "Wallet history is still owned or completing a saved write"
                }
                TallySessionRefusal::Capacity => "Wallet completion retention is at capacity",
            }
            .into(),
        })
}
