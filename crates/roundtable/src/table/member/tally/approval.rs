//! Live handoffs between public approval preparation stages. Only public
//! Checked facts and the original reviewed payment survive these boundaries.
use super::super::spending::ReviewedPayment;
use super::*;
use crate::{
    motion::signing_context::Checked,
    store::{
        fixed_acts::Act,
        latch::LatchState,
        orderings::{ApprovalPhase, PreparedApproval},
        proposals::ExactAuthorization,
    },
};
use crate::elapsed::Deadline as NativeDeadline;
use std::sync::Arc;

/// Native command lifetime before its exact consent is durable. Dropping the
/// guard stops uninvoked preparation; the Member retains an already owed write.
#[must_use = "retain until consent is saved or the command is canceled"]
pub struct TallyApprovalGuard {
    _guard: crate::store::orderings::ConsentGuard,
}
/// Passive proof of this exact original approval job's completed durable consent.
/// No constructor, serialization, owner, read revision or signing capability.
#[derive(Clone)]
pub struct TallyApprovalReceipt(crate::store::orderings::ConsentReceipt);
impl TallyApprovalReceipt {
    /// Whether this original job finished and proved its exact durable consent.
    /// This says nothing about current signing permission or later store health.
    pub fn saved(&self) -> bool {
        self.0.saved()
    }
}
impl TallyApprovalGuard {
    /// Observe the original completion without extending this guard or retaining
    /// its owner. Dropping this guard still stops uninvoked consent preparation.
    pub fn receipt(&self) -> TallyApprovalReceipt {
        TallyApprovalReceipt(self._guard.receipt())
    }
}

pub(super) struct Approval {
    pub(super) owner: Arc<()>,
    review: ReviewedPayment,
    id: [u8; 32],
    proposer: u8,
    pub(super) ready: Option<PreparedApproval>,
    // Give the completed preparation one dispatch opportunity. An
    // ineligible payment must yield even when it cannot use that turn.
    delivery_turn_given: bool,
    dependency: Option<DependencyProof>,
    dependency_work: Option<Box<crate::table::tally_delivery::Preparation>>,
}

/// Only immutable public verification is retained on the original approval.
/// Every use still authenticates the current protected object and reservation.
/// This value is neither serialized nor a signing/consent capability.
struct DependencyProof {
    act: [u8; 32],
    manifest: [u8; 32],
    author: u8,
    stream: [u8; 32],
    plane: crate::crypto::stream::Plane,
    publisher: [u8; 32],
    bundle: crate::table::tally_delivery::BundleFingerprint,
}
impl DependencyProof {
    fn current(&self, member: &Member, checked: &Checked, act: &Act) -> Result<bool, SpendError> {
        if self.act != act.plan.id().map_err(|_| SpendError::InvalidPayment)?
            || self.manifest != checked.id()
            || self.author != member.identity.my_slot
            || self.stream != member.stream.commitment()
            || self.plane != member.stream.plane()
            || self.publisher != member.publisher.public().serialize()
        {
            return Err(SpendError::Signing);
        }
        member
            .ledger
            .tally_dependency_matches(self.act, &self.bundle)
            .map_err(Into::into)
    }
}
impl Approval {
    /// Preparation owns a continuation until its final public stage is ready.
    /// Delivery retains the original review/dependency for reauthentication;
    /// keeping that public record is not an unfinished preparation operation.
    /// Any subsequent private work has its own live signing/own-use owner.
    pub(super) fn preparation_pending(&self) -> bool {
        self.ready
            .as_ref()
            .is_none_or(|ready| ready.phase != ApprovalPhase::Delivery)
    }

    pub(super) fn target(&self) -> Option<(Txid, u8)> {
        self.ready
            .as_ref()
            .filter(|r| r.phase != ApprovalPhase::Delivery || !self.delivery_turn_given)
            .map(|_| (self.review.txid(), self.proposer))
    }
}
pub(super) fn error(cause: crate::table::fixed_signing::Error) -> SpendError {
    match cause {
        crate::table::fixed_signing::Error::Store(error) => error.into(),
        crate::table::fixed_signing::Error::Chain => SpendError::StaleChain,
        _ => SpendError::Signing,
    }
}
impl Member {
    /// Choose the payment and proposer together. Take only the public
    /// Delivery hint here, before the selected payment can defer or refuse.
    /// An actual private continuation keeps its independent original owner.
    pub(in crate::table::member) fn take_tally_payment_turn(
        &mut self,
    ) -> Result<Option<(Txid, u8)>, SpendError> {
        let target = self.tally_private_target()?;
        if let Some(approval) = self.tally.as_mut().and_then(|s| s.approval.as_mut()) {
            if target == Some((approval.review.txid(), approval.proposer))
                && approval
                    .ready
                    .as_ref()
                    .is_some_and(|r| r.phase == ApprovalPhase::Delivery)
            {
                approval.delivery_turn_given = true;
            }
        }
        Ok(target)
    }

    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_next_consent_lane(
        &mut self,
        lane: crate::store::orderings::journal_worker::Reservation,
    ) {
        self.tally.as_mut().unwrap().next_consent_lane = Some(Box::new(lane));
    }
    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_approval_ready(
        &self,
    ) -> Option<(ApprovalPhase, Option<std::thread::ThreadId>)> {
        let ready = self.tally.as_ref()?.approval.as_ref()?.ready.as_ref()?;
        Some((ready.phase, ready.test_worker_id()))
    }
    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_approval_act_costs(
        &self,
        checked: &Checked,
    ) -> Result<[(&'static str, u128); 3], LedgerError> {
        self.tally
            .as_ref()
            .and_then(|s| s.approval.as_ref())
            .and_then(|a| a.ready.as_ref())
            .ok_or(LedgerError::ContextMismatch)?
            .test_act_public_costs(&self.ledger, checked)
    }
    /// Bind the pending consent to the original command, once, before yielding.
    /// Returns None for a synchronous/legacy approval or later public work.
    pub fn retain_pending_tally_approval(
        &mut self,
        review: &ReviewedPayment,
        deadline: NativeDeadline,
        admission: Arc<dyn crate::store::TallyStorageAdmission + Send + Sync>,
    ) -> Result<Option<TallyApprovalGuard>, SpendError> {
        let Some(state) = self.tally.as_mut() else {
            return Ok(None);
        };
        if let Some(proposer) = &state.proposer {
            let Some(original) = &proposer.review else {
                return Ok(None);
            };
            if !original.same_immutable(review) {
                return Err(SpendError::ReviewChanged);
            }
            return match state.completion.as_mut() {
                Some(signing::Completion::Proposer(job)) => Ok(job
                    .restrict_consent(deadline, admission)?
                    .map(|guard| TallyApprovalGuard { _guard: guard })),
                _ => Ok(None),
            };
        }
        let Some(approval) = &state.approval else {
            return Ok(None);
        };
        if !approval.review.same_immutable(review) {
            return Err(SpendError::ReviewChanged);
        }
        match state.completion.as_mut() {
            Some(signing::Completion::Approval(job)) => Ok(job
                .restrict_consent(deadline, admission)?
                .map(|guard| TallyApprovalGuard { _guard: guard })),
            _ => Ok(None),
        }
    }

    pub(in crate::table::member) fn tally_prepare_approval(
        &mut self,
        review: &ReviewedPayment,
        checked: &Checked,
        groups: &[u32],
        now: u64,
    ) -> Result<Option<Act>, SpendError> {
        if !self.poll_tally_storage_completion()? {
            return Ok(None);
        }
        let author = self.identity.my_slot;
        let id = checked
            .plan(author, groups)
            .and_then(|p| {
                p.id()
                    .map_err(|_| crate::motion::signing_context::Error::Binding)
            })
            .map_err(|_| SpendError::InvalidPayment)?;
        // Leave Tally installed while helpers inspect the protocol. Taking the
        // whole state here would make fixed_local_run_unusable select legacy
        // window rules even though this is an explicit Tally operation.
        let state = self.tally.as_mut().ok_or(SpendError::NotFormed)?;

        if state.approval.as_ref().is_some_and(|a| a.id != id) {
            if state
                .approval
                .as_ref()
                .is_some_and(|a| a.target().is_some())
            {
                return Err(LedgerError::Pending.into());
            }
            state.approval = None;
        }
        let held = state.approval.take();
        let Some(mut approval) = held else {
            #[cfg(test)]
            let reserved = state.next_consent_lane.take().map(|lane| *lane);
            #[cfg(not(test))]
            let reserved = None;
            let Some(lane) = checkpoint_lane(reserved)? else {
                return Err(LedgerError::Pending.into());
            };
            let owner = Arc::new(());
            let job = self
                .ledger
                .prepare_approval(
                    checked,
                    author,
                    groups,
                    ExactAuthorization {
                        txid: review.txid(),
                        outpoints: review.inputs.clone(),
                        baseline_commitment: review.baseline_commitment,
                        review_commitment: checked.review_commitment(),
                        terms_id: review.terms_id,
                        incarnation: review.incarnation,
                        recovered: false,
                        state: LatchState::Signing,
                    },
                    lane,
                    nonce_marker::installed(),
                    Arc::downgrade(&owner),
                )
                .map_err(error)?;
            let state = self.tally.as_mut().ok_or(SpendError::NotFormed)?;
            state.approval = Some(Box::new(Approval {
                owner,
                review: review.clone(),
                id,
                proposer: checked.profile().proposer,
                ready: None,
                delivery_turn_given: false,
                dependency: None,
                dependency_work: None,
            }));
            state.completion = Some(signing::Completion::Approval(Box::new(job)));
            return Ok(None);
        };
        if !approval.review.same_immutable(review) {
            return Err(SpendError::InvalidPayment);
        }
        let ready = approval.ready.take().ok_or(SpendError::Signing)?;
        match ready.phase {
            ApprovalPhase::Consent => {
                super::super::fixed_session::measure_public_work(
                    "approval-ready-validate",
                    || ready.validate(&self.ledger, checked),
                )?;
                if let Some(recovery) = self.fixed_local_approval_recovery(review, checked, id)? {
                    let job = ready
                        .repair(&mut self.ledger, checked, &recovery)
                        .map_err(error)?;
                    let state = self.tally.as_mut().ok_or(SpendError::NotFormed)?;
                    state.completion = Some(signing::Completion::RepairConsent(Box::new(job)));
                    state.approval = Some(approval);
                    return Ok(None);
                }
                if self.fixed_local_run_unusable(checked)? {
                    return Err(SpendError::Signing);
                }
                let job = ready
                    .advance(&self.ledger, checked, None, Arc::downgrade(&approval.owner))
                    .map_err(error)?;
                self.tally.as_mut().ok_or(SpendError::NotFormed)?.completion =
                    Some(signing::Completion::Approval(Box::new(job)));
            }
            ApprovalPhase::Prepared => {
                // act() validates this original owner, current consent and
                // Checked before authenticating the stored act. Do not repeat
                // that same read immediately before calling it.
                ready.act(&self.ledger, checked)?;
                if approval.dependency_work.is_none() {
                    approval.dependency_work =
                        Some(Box::new(crate::table::tally_delivery::Preparation::new(
                            &self.ledger,
                            checked,
                            author,
                            &self.stream,
                            self.publisher.public(),
                            now,
                        )?));
                }
                let work = approval
                    .dependency_work
                    .as_mut()
                    .ok_or(SpendError::Signing)?;
                let result = super::super::fixed_session::measure_public_work(
                    "approval-dependency-step",
                    || {
                        work.step(
                            &self.ledger,
                            checked,
                            author,
                            &self.stream,
                            &self.publisher,
                            &mut self.runtime,
                        )
                    },
                )?;
                let std::task::Poll::Ready(bundle) = result else {
                    approval.ready = Some(ready);
                    self.tally.as_mut().ok_or(SpendError::NotFormed)?.approval = Some(approval);
                    return Ok(None);
                };
                approval.dependency_work = None;
                // All envelopes, original seals, manifest and prior approval
                // partials have now been checked. No prefix reached storage.
                approval.dependency = Some(DependencyProof {
                    act: id,
                    manifest: checked.id(),
                    author,
                    stream: self.stream.commitment(),
                    plane: self.stream.plane(),
                    publisher: self.publisher.public().serialize(),
                    bundle: self.ledger.tally_dependency_fingerprint(&bundle)?,
                });
                let job = ready
                    .advance(
                        &self.ledger,
                        checked,
                        Some(bundle),
                        Arc::downgrade(&approval.owner),
                    )
                    .map_err(error)?;
                self.tally.as_mut().ok_or(SpendError::NotFormed)?.completion =
                    Some(signing::Completion::Approval(Box::new(job)));
            }
            ApprovalPhase::Delivery => {
                // This includes validate(); each turn still reads the current
                // binding and authorization, without retaining permission.
                let act =
                    super::super::fixed_session::measure_public_work("approval-ready-act", || {
                        ready.act(&self.ledger, checked)
                    })?;
                // Reauthenticate the current object and match its complete
                // reference to the public proof on this original approval. This does
                // not cache file existence, current consent or reserved capacity.
                let current = super::super::fixed_session::measure_public_work(
                    "approval-dependency",
                    || {
                        approval
                            .dependency
                            .as_ref()
                            .ok_or(SpendError::Signing)?
                            .current(self, checked, &act)
                    },
                )?;
                if !current {
                    return Err(SpendError::Signing);
                }
                approval.delivery_turn_given = true;
                approval.ready = Some(ready);
                self.tally.as_mut().ok_or(SpendError::NotFormed)?.approval = Some(approval);
                return Ok(Some(act));
            }
        }
        self.tally.as_mut().ok_or(SpendError::NotFormed)?.approval = Some(approval);
        Ok(None)
    }
}
