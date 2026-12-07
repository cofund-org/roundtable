//! Best-effort observation precedes acceptance; its captured prefix is reduced
//! before a local installation can begin. Only one acceptance can be pending.
use super::*;

use roundtable::elapsed::Deadline as NativeDeadline;
use std::time::Duration;

pub(super) type AcceptedObservation = Option<RefusalEvidence>;
pub(super) struct AcceptanceProbe {
    id: String,
    target: String,
    generation: u64,
    authority: roundtable::socket::hub::Authority,
    pub(super) until: NativeDeadline,
    sealed: bool,
    reader: InvitationObserver,
}
fn pending() -> BrowserError {
    BrowserError::Execution {
        status: crate::wallet::BrowserExecutionStatus::Deferred,
        details: "Checking invitation updates before joining; acceptance remains saved".into(),
    }
}
impl BrowserTableInvitationDecisions {
    pub(super) fn observe_before_install(
        &self,
        id: &str,
        initial: &Record,
        target: &str,
        execution: &crate::wallet::network_runtime::ExecutionToken,
        now: u64,
    ) -> Result<AcceptedObservation, BrowserError> {
        // An existing probe may contain admitted refusal evidence that still
        // must be saved after revocation. Reuse its capability only to drain
        // that prefix; creating a probe below still requires current authority.
        let held_authority = self
            .acceptance_probe
            .try_lock()
            .map_err(|_| pending())?
            .as_ref()
            .filter(|probe| probe.id == id && probe.target == target)
            .map(|probe| probe.authority.clone());
        let authority = match held_authority {
            Some(authority) => authority,
            None => self.relay_execution.capture(execution)?,
        };
        self.observe_before_install_captured(
            id,
            initial,
            target,
            execution,
            authority,
            execution.deadline(),
            now,
        )
    }
    pub(super) fn observe_before_install_captured(
        &self,
        id: &str,
        initial: &Record,
        target: &str,
        execution: &crate::wallet::network_runtime::ExecutionToken,
        authority: roundtable::socket::hub::Authority,
        end: Option<NativeDeadline>,
        now: u64,
    ) -> Result<AcceptedObservation, BrowserError> {
        // Read durable eligibility before acquiring the independent probe lock.
        // A terminal A must not prevent a later pending B in this same owner.
        let pending_ids = {
            let mut state = match self.inner.try_lock() {
                Ok(state) => state,
                Err(std::sync::TryLockError::WouldBlock) => return Err(pending()),
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    return Err(invalid("invitation decisions require reopening"))
                }
            };
            state.require_store()?;
            state
                .records
                .iter()
                .filter(|(_, record)| {
                    record.decision == BrowserTableInvitationDecision::AcceptedPending
                        && record.negotiated_refusal.is_none()
                })
                .map(|(id, _)| id.clone())
                .collect::<Vec<_>>()
        };
        let mut slot = self.acceptance_probe.try_lock().map_err(|_| pending())?;
        if slot
            .as_ref()
            .is_some_and(|probe| probe.id != id && !pending_ids.contains(&probe.id))
        {
            *slot = None;
        }

        if slot
            .as_ref()
            .is_some_and(|p| p.id != id || p.target != target)
        {
            return Err(invalid(
                "pending acceptance belongs to another installation target",
            ));
        }
        if slot.is_none() {
            execution.check()?;
            if !authority.is_current() {
                return Err(crate::wallet::network_runtime::ExecutionError::Canceled.into());
            }
            let invitation = validate_invitation(
                initial
                    .invitation
                    .as_deref()
                    .ok_or_else(|| invalid("invitation capsule missing"))?,
                mobile_network(initial.context.network)?,
            )?;
            let mut observer = InvitationObserver::new(
                invitation
                    .negotiated(),
                now,
            )
            .map_err(core_error)?;
            observer.set_transport_authority(authority.clone());
            *slot = Some(AcceptanceProbe {
                id: id.into(),
                target: target.into(),
                generation: execution.generation(),
                authority,
                until: {
                    let cap = NativeDeadline::after(Duration::from_secs(5))
                        .unwrap_or_else(|_| NativeDeadline::expired());
                    end.map_or(cap, |end| end.intersect(cap))
                },
                sealed: false,
                reader: observer,
            });
        }
        let probe = slot.as_mut().expect("probe established");
        // A resumed pending installation can reduce the old admitted prefix;
        // it cannot restart network work or renew that generation's deadline.
        if !probe.sealed
            && (probe.until.remaining().is_err()
                || probe.generation != execution.generation()
                || !execution.is_current()
                || !probe.authority.is_current())
        {
            probe.sealed = true;
            probe.reader.seal_ingress();
        }
        let turn_end = NativeDeadline::after(Duration::from_millis(75))
            .map_err(|_| invalid("invitation clock unavailable"))?;
        loop {
            let until = if probe.sealed {
                turn_end
            } else {
                probe.until.intersect(turn_end)
            };
            let progress = probe.reader.poll_until(now, until).map_err(core_error)?;
            let refusal = progress.refusals.first().cloned();
            if refusal.is_some() || (probe.sealed && probe.reader.ingress_drained()) {
                return Ok(refusal);
            }
            if probe.reader.ingress_failed() {
                return Err(BrowserError::Execution{status:crate::wallet::BrowserExecutionStatus::NeedsReconcile,details:"The received invitation update could not be fully checked; joining remains pending".into()});
            }
            if !probe.sealed || turn_end.remaining().is_err() {
                return Err(pending());
            }
        }
    }
    pub(super) fn finish_acceptance_probe(&self) {
        if let Ok(mut slot) = self.acceptance_probe.lock() {
            *slot = None;
        }
    }
}
