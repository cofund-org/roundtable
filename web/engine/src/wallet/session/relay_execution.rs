//! Native execution revokes logical relay owners without a session/wallet lock.

use crate::wallet::network_runtime::{ExecutionToken, InterruptRegistration};
use crate::wallet::BrowserError;
use roundtable::socket::hub::Authority;
use std::sync::{Arc, Mutex};

struct Adopted {
    generation: u64,
    authority: Authority,
    _interrupt: InterruptRegistration,
}
#[derive(Default)]
pub(super) struct RelayExecution(Mutex<Option<Adopted>>);
impl RelayExecution {
    pub fn capture(&self, token: &ExecutionToken) -> Result<Authority, BrowserError> {
        token.check()?;
        let mut slot = self
            .0
            .lock()
            .map_err(|_| BrowserError::internal("relay execution binding unavailable"))?;
        if let Some(current) = slot.as_ref() {
            if current.generation == token.generation() {
                if current.authority.is_current() {
                    return Ok(current.authority.clone());
                }
                // A runtime scope switch retires its socket capability without
                // revoking the host token. Rebuild only for a still-current owner;
                // the old capability and every write bound to it stay revoked.
                token.check()?;
            }
            if current.generation > token.generation() {
                return Err(crate::wallet::network_runtime::ExecutionError::Canceled.into());
            }
            current.authority.revoke();
        }
        let authority = Authority::adopted_until(token.deadline());
        let for_interrupt = authority.clone();
        let registration = token.add_interrupt(Arc::new(move || for_interrupt.revoke()));
        token.check()?;
        if !authority.is_current() {
            return Err(crate::wallet::network_runtime::ExecutionError::Canceled.into());
        }
        *slot = Some(Adopted {
            generation: token.generation(),
            authority: authority.clone(),
            _interrupt: registration,
        });
        Ok(authority)
    }
}

struct VisibleAdopted {
    execution_generation: u64,
    visible_generation: u64,
    authority: Authority,
    _interrupts: [InterruptRegistration; 2],
}

/// Foreground delivery is admitted only while both the session and its visible
/// owner remain current. Either revocation closes queued codec admission without
/// obtaining the member/wallet lock or renewing a persisted delivery lease.
#[derive(Default)]
pub(super) struct VisibleRelayExecution(Mutex<Option<VisibleAdopted>>);
impl VisibleRelayExecution {
    pub fn capture(
        &self,
        execution: &ExecutionToken,
        visible: &ExecutionToken,
    ) -> Result<Authority, BrowserError> {
        execution.check()?;
        visible.check()?;
        let mut slot = self
            .0
            .lock()
            .map_err(|_| BrowserError::internal("visible relay execution binding unavailable"))?;
        if let Some(current) = slot.as_ref() {
            if current.execution_generation > execution.generation()
                || current.visible_generation > visible.generation()
            {
                return Err(crate::wallet::network_runtime::ExecutionError::Canceled.into());
            }
            if current.execution_generation == execution.generation()
                && current.visible_generation == visible.generation()
            {
                if current.authority.is_current() {
                    return Ok(current.authority.clone());
                }
                execution.check()?;
                visible.check()?;
            }
        }
        let deadline = execution
            .deadline()
            .into_iter()
            .chain(visible.deadline())
            .reduce(roundtable::elapsed::Deadline::intersect);
        let authority = Authority::adopted_until(deadline);
        let registrations = [execution, visible].map(|token| {
            let for_interrupt = authority.clone();
            token.add_interrupt(Arc::new(move || for_interrupt.revoke()))
        });
        execution.check()?;
        visible.check()?;
        if !authority.is_current() {
            return Err(crate::wallet::network_runtime::ExecutionError::Canceled.into());
        }
        if let Some(previous) = slot.as_ref() {
            previous.authority.revoke();
        }
        *slot = Some(VisibleAdopted {
            execution_generation: execution.generation(),
            visible_generation: visible.generation(),
            authority: authority.clone(),
            _interrupts: registrations,
        });
        Ok(authority)
    }
}
