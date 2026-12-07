//! Bounded verification of saved public output, before any private gate.
use super::*;
use crate::table::tally_signing::Inspection;
use crate::{
    motion::signing_context::{Checked, VerifiedApproval},
    store::fixed_acts::Act,
};
use std::task::Poll;

#[expect(
    clippy::large_enum_variant,
    reason = "Move the saved public act without allocating a second recovery box."
)]
pub(super) enum Progress {
    Incomplete,
    Pending,
    Ready(Act),
}
impl Member {
    pub(super) fn tally_inspect_public_approval(
        &mut self,
        checked: &Checked,
        groups: &[u32],
    ) -> Result<Progress, SpendError> {
        let author = self.identity.my_slot;
        let plan = checked
            .plan(author, groups)
            .map_err(|_| SpendError::InvalidPayment)?;
        let id = plan.id().map_err(|_| SpendError::InvalidPayment)?;
        if let Some(held) = self
            .tally
            .as_ref()
            .and_then(|state| state.public_approval.as_ref())
        {
            if held.id() != id {
                let txid = held.txid();
                let usable = !self.ledger.fixed_work_closed(&txid)?
                    && self.ledger.musig2_chain_fresh(&txid)
                    && self
                        .ledger
                        .proposal_lifecycle(&txid)?
                        .is_some_and(|state| state.permits_dispatch() && !state.chain_suppressed)
                    && self
                        .ledger
                        .fixed_payment(&txid)?
                        .is_some_and(|p| p.completion.is_none());
                if usable {
                    // An incomplete other act still has its own ordinary private
                    // path. A second complete public vector waits for this slot.
                    let complete = match self.ledger.fixed_act_lookup(id)? {
                        Some(act) => {
                            if !act.tally_profile || act.plan != plan {
                                return Err(SpendError::Signing);
                            }
                            act.result.is_some() || act.tally.as_ref().is_some_and(|s| s.complete())
                        }
                        None => false,
                    };
                    return Ok(if complete {
                        Progress::Pending
                    } else {
                        Progress::Incomplete
                    });
                }
                self.tally.as_mut().unwrap().public_approval = None;
            }
        }
        let mut job = match self
            .tally
            .as_mut()
            .ok_or(SpendError::NotFormed)?
            .public_approval
            .take()
        {
            Some(job) => job,
            None => match super::super::fixed_session::measure_public_work(
                "saved-approval-start",
                || Inspection::new(&self.ledger, checked, author, groups),
            )
            .map_err(signing::error)?
            {
                Some(job) => Box::new(job),
                None => return Ok(Progress::Incomplete),
            },
        };
        let step = super::super::fixed_session::measure_public_work("saved-approval-step", || {
            job.step(&self.ledger, checked, author, groups)
        })
        .map_err(signing::error)?;
        match step {
            Poll::Pending => {
                self.tally.as_mut().unwrap().public_approval = Some(job);
                Ok(Progress::Pending)
            }
            Poll::Ready(act) if act.result.is_some() => {
                self.tally.as_mut().unwrap().public_approval = Some(job);
                Ok(Progress::Ready(act))
            }
            Poll::Ready(_) => {
                let state = self.tally.as_mut().unwrap();
                #[cfg(test)]
                let reserved = state.next_public_approval_lane.take().map(|lane| *lane);
                #[cfg(not(test))]
                let reserved = None;
                let Some(lane) = checkpoint_lane(reserved)? else {
                    state.public_approval = Some(job);
                    return Ok(Progress::Pending);
                };
                let flight = self.ledger.prepare_fixed_approval(
                    id,
                    job.proof().map_err(signing::error)?,
                    lane,
                )?;
                state.public_approval = Some(job);
                state.completion = Some(signing::Completion::PublicApproval(Box::new(flight)));
                Ok(Progress::Pending)
            }
        }
    }

    pub(in crate::table::member) fn tally_take_approval_proof(
        &mut self,
        id: [u8; 32],
    ) -> Result<VerifiedApproval, SpendError> {
        self.tally
            .as_mut()
            .and_then(|state| state.public_approval.take())
            .ok_or(SpendError::Signing)?
            .into_proof(id)
            .map_err(signing::error)
    }
}
