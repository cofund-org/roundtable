//! Verified inbox contributions impose a negative-evidence duty independent of
//! consent and marker availability. Keep one original owner through all windows.
use super::*;
use crate::{
    motion::{
        nonce_window::{Scope, WindowId},
        signing_context::{Checked, VerifiedApproval},
    },
    store::orderings::{
        fixed_inbox::Object, journal_worker, Ledger, NonceBurnReceipt, NonceEvidence,
    },
    table::nonce_windows,
};
use roundtable_core::runtime::nonce_evidence::Outcome;
use std::{collections::VecDeque, sync::Arc, task::Poll};

fn error(cause: nonce_windows::Error) -> SpendError {
    match cause {
        nonce_windows::Error::Store(error) => error.into(),
        nonce_windows::Error::Invalid => SpendError::InvalidPayment,
        _ => SpendError::Signing,
    }
}

pub(super) struct Work {
    evidence: Option<NonceEvidence>,
    remaining: VecDeque<(WindowId, Scope, u32)>,
    marker: Option<Arc<dyn nonce_marker::NonceMarker>>,
    object: Option<Object>,
    plan: [u8; 32],
}
pub(super) struct Ready {
    receipt: NonceBurnReceipt,
    awaiting_inbox: bool,
    object: Object,
    plan: [u8; 32],
}
impl Ready {
    /// Only the owed original inbox turn is unfinished work. Keep its receipt
    /// afterward for authenticated idempotent replay, without retaining priority.
    pub(super) fn inbox_pending(&self) -> bool {
        self.awaiting_inbox
    }

    fn matches(&self, ledger: &Ledger, object: &Object, plan: [u8; 32]) -> bool {
        self.receipt.owns(ledger)
            && self.plan == plan
            && self.object.slot == object.slot
            && self.object.author == object.author
            && self.object.kind == object.kind
            && self.object.txid == object.txid
            && self.object.body == object.body
            && self.object.originals == object.originals
    }
}
impl Work {
    pub(super) fn ready(&mut self) -> bool {
        self.evidence
            .as_mut()
            .is_none_or(|evidence| evidence.ready())
    }
    pub(super) fn poll(&mut self, ledger: &mut Ledger) -> Poll<Result<Ready, SpendError>> {
        let Some(evidence) = self.evidence.as_mut() else {
            return Poll::Ready(Err(LedgerError::ContextMismatch.into()));
        };
        match evidence.poll(ledger, self.marker.as_deref()) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(cause)) => return Poll::Ready(Err(error(cause))),
            Poll::Ready(Ok(Outcome::Burn(_))) => {}
            Poll::Ready(Ok(_)) => return Poll::Ready(Err(LedgerError::ContextMismatch.into())),
        }
        if let Some((id, scope, mask)) = self.remaining.pop_front() {
            if evidence
                .continue_verified_burn(ledger, id, scope, mask)
                .is_err()
            {
                ledger.require_reopen();
                return Poll::Ready(Err(LedgerError::ReopenRequired.into()));
            }
            return Poll::Pending;
        }
        let receipt = match self
            .evidence
            .take()
            .expect("completed evidence")
            .finish_verified_burn(ledger)
        {
            Ok(receipt) => receipt,
            Err(_) => {
                ledger.require_reopen();
                return Poll::Ready(Err(LedgerError::ReopenRequired.into()));
            }
        };
        let Some(object) = self.object.take() else {
            return Poll::Ready(Err(LedgerError::ContextMismatch.into()));
        };
        Poll::Ready(Ok(Ready {
            receipt,
            awaiting_inbox: true,
            object,
            plan: self.plan,
        }))
    }
}
impl Member {
    /// Read-only names/flags for qualification of existing continuation owners.
    /// No storage access, permission, consumption or deadline change.
    #[cfg(any(test, feature = "test-support"))]
    pub fn tally_test_payment_continuations(
        &self,
    ) -> (Option<&'static str>, bool, Option<bool>, bool) {
        use crate::store::orderings::ApprovalPhase;
        let Some(state) = self.tally.as_ref() else {
            return (None, false, None, false);
        };
        (
            state.approval.as_ref().map(|approval| {
                match approval.ready.as_ref().map(|ready| ready.phase) {
                    None => "pending-receipt",
                    Some(ApprovalPhase::Consent) => "consent",
                    Some(ApprovalPhase::Prepared) => "prepared",
                    Some(ApprovalPhase::Delivery) => "delivery",
                }
            }),
            state.proposer.is_some(),
            state.own_use.as_ref().map(|ready| ready.awaiting_inbox),
            state
                .live
                .as_ref()
                .is_some_and(|live| live.signing.is_some()),
        )
    }
    /// Caller has reauthenticated all originals and verified the selected groups.
    /// False means wait, including worker pressure; do not accept/count the object.
    pub(in crate::table::member) fn tally_record_own_use(
        &mut self,
        checked: &Checked,
        approval: &VerifiedApproval,
        object: &Object,
    ) -> Result<bool, SpendError> {
        let author = self.identity.my_slot;
        if approval.approval().author != author
            || object.author != author
            || object.kind != 1
            || author == checked.profile().proposer
            || approval.approval().manifest != checked.id()
        {
            return Err(SpendError::InvalidPayment);
        }
        let plan = checked
            .plan(author, &approval.approval().selected())
            .map_err(|_| SpendError::InvalidPayment)?;
        let id = plan.id().map_err(|_| SpendError::InvalidPayment)?;
        let state = self.tally.as_mut().ok_or(SpendError::Signing)?;
        if state.completion.is_some() {
            return Ok(false);
        }
        if state
            .approval_recovery_resume
            .as_deref()
            .is_some_and(|held| held != object)
        {
            return Ok(false);
        }
        if let Some(ready) = state.own_use.as_mut() {
            if ready.matches(&self.ledger, object, id) {
                ready.awaiting_inbox = false;
                return Ok(true);
            }
            if ready.awaiting_inbox && ready.receipt.owns(&self.ledger) {
                // Resume the original inbox object before another proposal can
                // replace this completed handoff and make both sessions spin.
                return Ok(false);
            }
        }
        // One inbox slot per (transaction, manifest, author). Keep at most one
        // completed object; switching sessions may repeat idempotent evidence.
        state.own_use = None;
        let supply = self.ledger.tally_supply()?;
        let mut remaining = VecDeque::new();
        for (offer_id, mask) in &plan.claims {
            let offer = checked
                .manifest()
                .offers
                .iter()
                .find(|offer| offer.id().ok() == Some(*offer_id))
                .ok_or(SpendError::InvalidPayment)?;
            let crate::motion::sign_protocol::ManifestOffer::Tally(offer) = offer else {
                return Err(SpendError::InvalidPayment);
            };
            let header = offer.header.id().map_err(|_| SpendError::InvalidPayment)?;
            if let Some(local) = supply.windows.get(&header) {
                remaining.push_back((
                    local.allocation,
                    crate::store::tally_supply::scope(&offer.header),
                    *mask,
                ));
            }
        }
        let Some((allocation, scope, mask)) = remaining.pop_front() else {
            return Ok(true);
        };
        #[cfg(test)]
        let reserved = state.next_own_use_lane.take().map(|lane| *lane);
        #[cfg(not(test))]
        let reserved: Option<journal_worker::Reservation> = None;
        let lane = match reserved.map_or_else(journal_worker::Reservation::new, Ok) {
            Ok(lane) => lane,
            Err(LedgerError::Capacity) => return Ok(false),
            Err(cause) => return Err(cause.into()),
        };
        let evidence = self
            .ledger
            .prepare_verified_nonce_burn(allocation, scope, mask, (plan.manifest, id), lane)
            .map_err(error)?;
        state.completion = Some(signing::Completion::OwnUse(Box::new(Work {
            evidence: Some(evidence),
            remaining,
            marker: nonce_marker::installed(),
            plan: id,
            object: Some(Object {
                slot: object.slot,
                author: object.author,
                kind: object.kind,
                txid: object.txid,
                body: object.body.clone(),
                originals: object.originals.clone(),
            }),
        })));
        Ok(false)
    }
    /// Give the original object one resume turn before the fair inbox cursor.
    /// A rejected/deleted object must not pin the cursor forever. Authentication
    /// is repeated by the consumer during that same serialized turn.
    pub(in crate::table::member) fn tally_take_own_use_resume(&mut self) -> Option<[u8; 32]> {
        let state = self.tally.as_mut()?;
        let ready = state.own_use.as_mut()?;
        if !ready.receipt.owns(&self.ledger) {
            state.own_use = None;
            return None;
        }
        if !std::mem::take(&mut ready.awaiting_inbox) {
            return None;
        }
        Some(ready.object.slot)
    }
    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_next_own_use_lane(
        &mut self,
        lane: journal_worker::Reservation,
    ) {
        self.tally.as_mut().unwrap().next_own_use_lane = Some(Box::new(lane));
    }
}
