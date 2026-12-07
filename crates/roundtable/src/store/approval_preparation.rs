//! Public approval preparation on the original native owner. Every poll runs
//! on that owner's I/O executor; readiness is memory-only. No signer is held.
use super::fixed_act_preparation::Input;
use super::*;
use crate::{
    motion::signing_context::Checked,
    store::{
        fixed_acts::{Act, Record as ActRecord},
        proposal_journal::Record,
        proposals::ExactAuthorization,
    },
    table::{fixed_signing::Error, nonce_marker::NonceMarker, tally_delivery::Bundle},
};
use roundtable_core::runtime::approval_preparation::{Action, Request, Sequence};
use std::{sync::Weak, task::Poll};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Phase {
    Consent,
    Prepared,
    Delivery,
}

/// A completed public stage. A new stage rechecks the fresh Checked and consent;
/// this value does not preserve a read revision or grant private permission.
pub(crate) struct PreparedApproval {
    owner: Arc<Barriers>,
    input: Input,
    live: Weak<()>,
    lane: Option<journal_worker::Reservation>,
    pub(crate) phase: Phase,
}
impl PreparedApproval {
    pub(crate) fn repair(
        mut self,
        ledger: &mut Ledger,
        checked: &Checked,
        recovery: &crate::table::fixed_signing::RecoveredApproval,
    ) -> Result<RepairingApproval, Error> {
        self.validate(ledger, checked)?;
        if self.phase != Phase::Consent
            || recovery.plan().id().map_err(|_| Error::Binding)? != self.input.id
        {
            return Err(Error::Binding);
        }
        let lane = self.lane.take().ok_or(Error::Binding)?;
        let flight = ledger.prepare_approval_recovery(checked, recovery, lane)?;
        Ok(RepairingApproval {
            ready: Some(self),
            flight,
        })
    }
    #[cfg(test)]
    pub(crate) fn test_worker_id(&self) -> Option<std::thread::ThreadId> {
        self.lane
            .as_ref()
            .map(journal_worker::Reservation::worker_id)
    }

    #[cfg(test)]
    pub(crate) fn test_act_public_costs(
        &self,
        ledger: &Ledger,
        checked: &Checked,
    ) -> Result<[(&'static str, u128); 3], LedgerError> {
        if !Arc::ptr_eq(&self.owner, &ledger.barriers) || self.live.upgrade().is_none() {
            return Err(LedgerError::ContextMismatch);
        }
        let started = crate::clock::Instant::now();
        self.input.matches(checked)?;
        let matches = started.elapsed().as_micros();
        let started = crate::clock::Instant::now();
        self.input.authority(ledger)?;
        let authority = started.elapsed().as_micros();
        let started = crate::clock::Instant::now();
        let existing = self.input.existing(ledger)?;
        let existing_us = started.elapsed().as_micros();
        assert_eq!(existing, Some(self.act(ledger, checked)?));
        Ok([
            ("approval-plan-matches", matches),
            ("approval-current-authority", authority),
            ("approval-current-act", existing_us),
        ])
    }

    pub(crate) fn validate(&self, ledger: &Ledger, checked: &Checked) -> Result<(), LedgerError> {
        if !Arc::ptr_eq(&self.owner, &ledger.barriers) || self.live.upgrade().is_none() {
            return Err(LedgerError::ContextMismatch);
        }
        self.input.matches(checked)?;
        self.input.authority(ledger)?;
        Ok(())
    }
    pub(crate) fn act(&self, ledger: &Ledger, checked: &Checked) -> Result<Act, LedgerError> {
        self.validate(ledger, checked)?;
        self.input
            .existing(ledger)?
            .ok_or(LedgerError::ContextMismatch)
    }
    pub(crate) fn advance(
        mut self,
        ledger: &Ledger,
        checked: &Checked,
        bundle: Option<Bundle>,
        live: Weak<()>,
    ) -> Result<ApprovalPreparation, Error> {
        self.validate(ledger, checked)?;
        if !Weak::ptr_eq(&self.live, &live) {
            return Err(Error::Binding);
        }
        let (phase, sequence) = match (self.phase, bundle.as_ref()) {
            (Phase::Consent, None) => (Phase::Prepared, Sequence::prepared()),
            (Phase::Prepared, Some(bundle)) if bundle.act() == self.input.id => {
                (Phase::Delivery, Sequence::delivery())
            }
            _ => return Err(Error::Binding),
        };
        let lane = self.lane.take().ok_or(Error::Binding)?;
        ApprovalPreparation::new(
            ledger, self.input, phase, sequence, lane, live, None, None, bundle,
        )
    }
}

/// Retains the original public preparation and reserved worker while an exact
/// authenticated original repairs storage. It cannot recreate a live owner.
pub(crate) struct RepairingApproval {
    ready: Option<PreparedApproval>,
    flight: ApprovalRecovery,
}
impl RepairingApproval {
    pub(crate) fn ready(&mut self) -> bool {
        self.flight.ready()
    }
    pub(crate) fn poll(
        &mut self,
        ledger: &mut Ledger,
    ) -> Poll<Result<Option<PreparedApproval>, Error>> {
        let (act, lane) = match self.flight.poll(ledger) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error.into())),
            Poll::Ready(Ok(result)) => result,
        };
        let Some(mut ready) = self.ready.take() else {
            return Poll::Ready(Err(Error::Binding));
        };
        if ready.live.upgrade().is_none() {
            return Poll::Ready(Ok(None));
        }
        let result = (|| {
            ready.input.authority(ledger)?;
            if ready.input.existing(ledger)?.as_ref() != Some(&act) {
                return Err(Error::Binding);
            }
            ready.lane = Some(lane);
            Ok(Some(ready))
        })();
        Poll::Ready(result)
    }
}

/// Cancellation of an original command before consent is durable. It never
/// cancels an invoked append. Following public preparation uses durable consent.
pub(super) struct ConsentBound {
    pub(super) stopped: std::sync::atomic::AtomicBool,
    pub(super) deadline: crate::elapsed::Deadline,
    pub(super) admission: Arc<dyn crate::store::TallyStorageAdmission + Send + Sync>,
    receipt: ConsentReceipt,
}
/// Historical completion only. It retains no owner, admission or storage lease.
#[derive(Clone)]
pub(crate) struct ConsentReceipt(Arc<std::sync::atomic::AtomicBool>);
impl ConsentReceipt {
    pub(crate) fn saved(&self) -> bool {
        self.0.load(std::sync::atomic::Ordering::Acquire)
    }
}
impl ConsentBound {
    pub(super) fn admit<T>(
        &self,
        mut effect: impl FnMut() -> Result<T, Error>,
    ) -> Result<T, Error> {
        let mut result = None;
        let admitted = self.admission.invoke(&mut || {
            result = Some(if !self.is_current() {
                Err(LedgerError::StaleProposal.into())
            } else {
                effect()
            });
        });
        if admitted.is_err() {
            self.stopped
                .store(true, std::sync::atomic::Ordering::Release);
        }
        // If a host reports failure after invocation, retain any already
        // prepared append. Never abandon its original completion obligation.
        result.unwrap_or_else(|| Err(admitted.err().unwrap_or(LedgerError::StaleProposal).into()))
    }

    pub(super) fn is_current(&self) -> bool {
        use std::sync::atomic::Ordering;
        if self.stopped.load(Ordering::Acquire) {
            return false;
        }
        if self.deadline.remaining().is_err() {
            self.stopped.store(true, Ordering::Release);
            return false;
        }
        true
    }

    pub(super) fn new(
        deadline: crate::elapsed::Deadline,
        admission: Arc<dyn crate::store::TallyStorageAdmission + Send + Sync>,
    ) -> Self {
        Self {
            stopped: std::sync::atomic::AtomicBool::new(false),
            deadline,
            admission,
            receipt: ConsentReceipt(Arc::new(std::sync::atomic::AtomicBool::new(false))),
        }
    }
    /// Call only after this original job is terminal and all its invoked writes
    /// have been adopted. An uncertain opening or a foreign/stale read proves
    /// nothing. This receipt can report consent, never authorize later work.
    pub(super) fn record_completion(
        &self,
        ledger: &Ledger,
        read: &protocol_read::Read<()>,
        expected: Option<&ExactAuthorization>,
    ) {
        let Some(expected) = expected else {
            return;
        };
        if expected.recovered
            || expected.state != LatchState::Signing
            || read.current(ledger).is_err()
        {
            return;
        }
        let mut expected = expected.clone();
        expected.outpoints.sort_unstable();
        if ledger
            .exact_authorization(&expected.txid)
            .is_ok_and(|actual| actual.as_ref() == Some(&expected))
            && read.current(ledger).is_ok()
        {
            self.receipt
                .0
                .store(true, std::sync::atomic::Ordering::Release);
        }
    }
}
pub(crate) struct ConsentGuard(pub(super) Arc<ConsentBound>);
impl ConsentGuard {
    pub(crate) fn receipt(&self) -> ConsentReceipt {
        self.0.receipt.clone()
    }
}
impl Drop for ConsentGuard {
    fn drop(&mut self) {
        self.0
            .stopped
            .store(true, std::sync::atomic::Ordering::Release);
    }
}

pub(crate) struct ApprovalPreparation {
    owner: Arc<Barriers>,
    _lease: Arc<crate::store::lease::Lease>,
    read: protocol_read::Read<()>,
    live: Weak<()>,
    input: Option<Input>,
    phase: Phase,
    sequence: Sequence,
    lane: Option<journal_worker::Reservation>,
    pending: Option<(Request, Record, journal_worker::Pending)>,
    authorization: Option<ExactAuthorization>,
    marker: Option<Arc<dyn NonceMarker>>,
    bundle: Option<Bundle>,
    finished: bool,
    started: bool,
    consent_bound: Option<Arc<ConsentBound>>,
}
impl Ledger {
    #[expect(
        clippy::too_many_arguments,
        reason = "Keep checked inputs, exact authorization, reserved lane, independent marker and live owner explicit."
    )]
    pub(crate) fn prepare_approval(
        &self,
        checked: &Checked,
        author: u8,
        groups: &[u32],
        authorization: ExactAuthorization,
        lane: journal_worker::Reservation,
        marker: Option<Arc<dyn NonceMarker>>,
        live: Weak<()>,
    ) -> Result<ApprovalPreparation, Error> {
        let input = Input::capture(checked, author, groups, checked.manifest_bytes())?;
        if !input.tally_profile() || !input.accepts_authorization(&authorization) {
            return Err(Error::Binding);
        }
        let sequence = Sequence::consent(
            u8::try_from(input.profile.owners.len()).map_err(|_| Error::Binding)?,
        )
        .map_err(|_| Error::Binding)?;
        ApprovalPreparation::new(
            self,
            input,
            Phase::Consent,
            sequence,
            lane,
            live,
            Some(authorization),
            marker,
            None,
        )
    }
}
#[cfg(test)]
impl Ledger {
    /// Drive the same two public preparation stages as the member, starting
    /// from consent already recorded by the fixture.
    pub(crate) fn prepare_test_tally_act(
        &mut self,
        checked: &Checked,
        author: u8,
        groups: &[u32],
    ) -> Result<(), Error> {
        let txid = checked
            .manifest()
            .proposal
            .txid()
            .map_err(|_| Error::Binding)?;
        let authorization = self.exact_authorization(&txid)?.ok_or(Error::Binding)?;
        let owner = Arc::new(());
        let consent = self.prepare_approval(
            checked,
            author,
            groups,
            authorization,
            journal_worker::Reservation::new()?,
            crate::table::nonce_marker::installed(),
            Arc::downgrade(&owner),
        )?;
        let finish = |ledger: &mut Ledger, mut work: ApprovalPreparation| {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            loop {
                match work.poll(ledger) {
                    Poll::Ready(done) => return done?.ok_or(Error::Closed),
                    Poll::Pending => {
                        assert!(
                            std::time::Instant::now() < deadline,
                            "approval preparation timed out"
                        );
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                }
            }
        };
        let consent = finish(self, consent)?;
        let prepared = consent.advance(self, checked, None, Arc::downgrade(&owner))?;
        let prepared = finish(self, prepared)?;
        prepared.act(self, checked)?;
        Ok(())
    }
}

impl ApprovalPreparation {
    #[cfg(test)]
    pub(crate) fn test_worker_id(&self) -> Option<std::thread::ThreadId> {
        self.lane
            .as_ref()
            .map(journal_worker::Reservation::worker_id)
    }

    #[allow(clippy::too_many_arguments)]
    fn new(
        ledger: &Ledger,
        input: Input,
        phase: Phase,
        sequence: Sequence,
        lane: journal_worker::Reservation,
        live: Weak<()>,
        authorization: Option<ExactAuthorization>,
        marker: Option<Arc<dyn NonceMarker>>,
        bundle: Option<Bundle>,
    ) -> Result<Self, Error> {
        Ok(Self {
            owner: ledger.barriers.clone(),
            _lease: ledger.store.lease.clone(),
            read: ledger.protocol_read(|_| Ok(()))?,
            live,
            input: Some(input),
            phase,
            sequence,
            lane: Some(lane),
            pending: None,
            authorization,
            marker,
            bundle,
            finished: false,
            started: false,
            consent_bound: None,
        })
    }
    pub(crate) fn restrict_consent(
        &mut self,
        deadline: crate::elapsed::Deadline,
        admission: Arc<dyn crate::store::TallyStorageAdmission + Send + Sync>,
    ) -> Result<Option<ConsentGuard>, LedgerError> {
        if self.phase != Phase::Consent {
            return Ok(None);
        }
        if self.consent_bound.is_some() || self.started || self.pending.is_some() || self.finished {
            return Err(LedgerError::ContextMismatch);
        }
        let bound = Arc::new(ConsentBound::new(deadline, admission));
        self.consent_bound = Some(bound.clone());
        Ok(Some(ConsentGuard(bound)))
    }
    pub(crate) fn ready(&mut self) -> bool {
        self.pending
            .as_mut()
            .is_none_or(|(_, _, pending)| pending.ready())
    }
    pub(crate) fn poll(
        &mut self,
        ledger: &mut Ledger,
    ) -> Poll<Result<Option<PreparedApproval>, Error>> {
        if !Arc::ptr_eq(&self.owner, &ledger.barriers) {
            return Poll::Ready(Err(Error::Binding));
        }
        if self.finished {
            return Poll::Ready(Err(Error::Binding));
        }
        let result = self.step(ledger);
        if result.is_ready() {
            self.finished = true;
            if let Some(bound) = &self.consent_bound {
                bound.record_completion(ledger, &self.read, self.authorization.as_ref());
            }
        }
        result
    }
    fn step(&mut self, ledger: &mut Ledger) -> Poll<Result<Option<PreparedApproval>, Error>> {
        match self.step_inner(ledger) {
            Ok(result) => result.map(Ok),
            Err(error) => Poll::Ready(Err(error)),
        }
    }
    fn step_inner(&mut self, ledger: &mut Ledger) -> Result<Poll<Option<PreparedApproval>>, Error> {
        let live = self.live.upgrade().filter(|_| {
            self.consent_bound
                .as_ref()
                .is_none_or(|bound| bound.is_current())
        });
        if live.is_none() {
            self.sequence.stop();
        }
        let request = if let Some((_, _, pending)) = &mut self.pending {
            let outcome = match pending.poll() {
                Poll::Pending => return Ok(Poll::Pending),
                Poll::Ready(r) => r,
            };
            let (request, record, _) = self.pending.take().ok_or(Error::Binding)?;
            ledger.adopt_preparation_write(&mut self.read, &mut self.lane, &record, outcome)?;
            #[cfg(any(test, feature = "test-support"))]
            match request.action() {
                Action::Capacity => crate::table::cut::Cut::FixedCapacityReserved.reached(),
                Action::Consent => crate::table::cut::Cut::AfterSigningLatched.reached(),
                _ => {}
            }
            request
        } else {
            if live.is_none() {
                return Ok(Poll::Ready(None));
            }
            self.read.current(ledger)?;
            self.started = true;
            let request = self.sequence.request().map_err(|_| Error::Binding)?;
            if let Some((record, append)) = self.admitted_effect(ledger, request.action())? {
                let lane = self.lane.take().ok_or(Error::Binding)?;
                self.pending = Some((request, record, lane.dispatch(append)));
                return Ok(Poll::Pending);
            }
            request
        };
        if live.is_none() {
            let _ = self.sequence.apply(request.complete());
            return Ok(Poll::Ready(None));
        }
        if !self
            .sequence
            .apply(request.complete())
            .map_err(|_| Error::Binding)?
        {
            return Ok(Poll::Pending);
        }
        Ok(Poll::Ready(Some(PreparedApproval {
            owner: self.owner.clone(),
            input: self.input.take().ok_or(Error::Binding)?,
            live: self.live.clone(),
            phase: self.phase,
            lane: if self.phase == Phase::Delivery {
                self.lane.take();
                None
            } else {
                self.lane.take()
            },
        })))
    }
    fn admitted_effect(
        &self,
        ledger: &mut Ledger,
        action: Action,
    ) -> Result<Option<(Record, JournalAppend)>, Error> {
        let Some(bound) = &self.consent_bound else {
            return self.effect(ledger, action);
        };
        bound.admit(|| self.effect(ledger, action))
    }
    fn effect(
        &self,
        ledger: &mut Ledger,
        action: Action,
    ) -> Result<Option<(Record, JournalAppend)>, Error> {
        let input = self.input.as_ref().ok_or(Error::Binding)?;
        if ledger.fixed_work_closed(&input.txid)? {
            return Err(LedgerError::ProposalClosed.into());
        }
        let profile = &input.profile;
        let author = input.plan.author;
        // Fresh record candidates are derived only under the unchanged original
        // revision. The sequence never treats a skipped idempotent step as a write.
        let mut files = None;
        let record = match action {
            Action::PaymentBudget | Action::Payment | Action::Capacity | Action::Child(_) => ledger
                .preparation_reservation(action, input.txid, profile, input.baseline, author)?,
            Action::Consent => {
                let authorization = self.authorization.as_ref().ok_or(Error::Binding)?;
                if ledger
                    .exact_authorization(&input.txid)?
                    .is_none_or(|a| a.recovered)
                {
                    let host = crate::table::fixed_proposing::approval_host_with_marker(
                        ledger,
                        &input.txid,
                        self.marker.as_deref(),
                    )?;
                    ledger.fixed_payment_authorization(authorization, host)?
                } else {
                    // A pre-existing consent still has to match the captured
                    // Checked; it is not substituted by a different review.
                    input.authority(ledger)?;
                    None
                }
            }
            Action::Prepared => {
                if input.existing(ledger)?.is_some() {
                    None
                } else {
                    let prepared = input.prepare(ledger)?;
                    files = Some((prepared.blobs, prepared.manifest, Some(prepared.evidence)));
                    Some(Record::FixedAct(prepared.record))
                }
            }
            Action::Dependencies => {
                let bundle = self.bundle.as_ref().ok_or(Error::Binding)?;
                match ledger.tally_dependency_preparation(bundle)? {
                    Some((record, blobs, bytes)) => {
                        files = Some((blobs, bytes, None));
                        Some(record)
                    }
                    None => None,
                }
            }
            Action::DeliveryBudget => {
                let bundle = self.bundle.as_ref().ok_or(Error::Binding)?;
                ledger.local_execution_sql_reservation(
                    &input.txid,
                    crate::table::tally_delivery::scope(input.id),
                    bundle.sql_bytes()?,
                )?
            }
        };
        let Some(record) = record else {
            return Ok(None);
        };
        let mut append = ledger.prepare_spending_append(action, &record)?;
        if let Some((blobs, bytes, evidence)) = files {
            append = match evidence {
                Some(evidence) => append.with_fixed_preparation_blobs(blobs, bytes, evidence)?,
                None => append.with_dependency_blob(blobs, bytes)?,
            };
        }
        Ok(Some((record, append)))
    }
}

// Both spending roles run these reservations against the current ledger
// revision and adopt only the completion of their own dispatched append.
impl Ledger {
    pub(super) fn preparation_reservation(
        &self,
        action: Action,
        txid: Txid,
        profile: &crate::motion::signing_layout::Profile,
        baseline: [u8; 32],
        author: u8,
    ) -> Result<Option<Record>, Error> {
        Ok(match action {
            Action::PaymentBudget => {
                if self
                    .fixed_payment_reservation(
                        txid,
                        profile.wallet,
                        profile.configuration,
                        baseline,
                        author,
                    )?
                    .is_some()
                {
                    self.local_execution_sql_reservation(
                        &txid,
                        crate::store::fixed_payments::owner(
                            profile.wallet,
                            profile.configuration,
                            txid.to_byte_array(),
                        ),
                        super::admission::LOCAL_ACTION_SQL_RESERVE,
                    )?
                } else {
                    None
                }
            }
            Action::Payment => self
                .fixed_payment_reservation(
                    txid,
                    profile.wallet,
                    profile.configuration,
                    baseline,
                    author,
                )?
                .map(|record| Record::FixedAct(ActRecord::Payment(record))),
            Action::Capacity => {
                self.fixed_capacity_reservation(txid, profile, baseline, author)?
                    .1
            }
            Action::Child(seat) => {
                let (capacity, record) =
                    self.fixed_capacity_reservation(txid, profile, baseline, author)?;
                if record.is_some() || seat >= capacity.members {
                    return Err(Error::Binding);
                }
                if !capacity.assigned.contains_key(&seat) {
                    self.signing_blobs(true)?
                        .ensure_unused_owned(capacity.owner(seat), capacity.unfilled_kinds(seat))?;
                    #[cfg(any(test, feature = "test-support"))]
                    crate::table::cut::Cut::FixedCapacityChildAllocated.reached();
                }
                None
            }
            _ => return Err(Error::Binding),
        })
    }

    pub(super) fn prepare_spending_append(
        &mut self,
        action: Action,
        record: &Record,
    ) -> Result<JournalAppend, Error> {
        self.reserve_journal_records(std::slice::from_ref(record))?;
        let payment_blobs = if action == Action::Payment {
            Some(self.signing_blobs(true)?)
        } else {
            None
        };
        let mut append =
            self.prepare_journal_append(&record.encode().ok_or(LedgerError::Capacity)?)?;
        if let Some(blobs) = payment_blobs {
            append = append.with_payment_slots(blobs)?;
        }
        Ok(append)
    }

    pub(super) fn adopt_preparation_write(
        &mut self,
        read: &mut protocol_read::Read<()>,
        lane: &mut Option<journal_worker::Reservation>,
        expected: &Record,
        outcome: Result<journal_worker::Outcome, LedgerError>,
    ) -> Result<(), LedgerError> {
        let adopted = (|| {
            read.before_append_completion(self)?;
            let outcome = outcome?;
            *lane = Some(outcome.lane);
            let receipt = outcome.receipt?;
            if !receipt.is_preparation_record(expected) {
                return Err(LedgerError::ContextMismatch);
            }
            self.complete_journal_append(receipt)?;
            *read = self.protocol_read(|_| Ok(()))?;
            Ok(())
        })();
        if adopted.is_err() {
            self.require_reopen();
            return Err(LedgerError::ReopenRequired);
        }
        Ok(())
    }
}
