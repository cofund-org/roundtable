//! Original-owner proposal persistence. Only public plans cross durable waits.
use super::approval_preparation::{ConsentBound, ConsentGuard};
use super::fixed_proposal_store::ProposerWrite;
use super::*;
use crate::{
    motion::signing_context::PreparedProposal,
    store::{fixed_proposals::Proposal, proposal_journal::Record, proposals::ExactAuthorization},
    table::{
        fixed_signing::Error,
        nonce_marker::{MarkerError, NonceMarker},
    },
};
use roundtable_core::runtime::approval_preparation::{Action, Request, Sequence};
use std::{sync::Weak, task::Poll};

#[expect(
    clippy::large_enum_variant,
    reason = "Deliver the original committed proposal by move without adding a completion-time allocation."
)]
pub(crate) enum ProposerOutcome {
    Prepared(Proposal),
    /// The original consent is durable, but host protection refused plan work.
    ApprovedOnly(Error),
}
pub(crate) struct ProposerPreparation {
    owner: Arc<Barriers>,
    _lease: Arc<crate::store::lease::Lease>,
    read: protocol_read::Read<()>,
    live: Weak<()>,
    plan: PreparedProposal,
    authorization: Option<ExactAuthorization>,
    host: [u8; 32],
    marker: Option<Arc<dyn NonceMarker>>,
    sequence: Sequence,
    lane: Option<journal_worker::Reservation>,
    pending: Option<(Request, Record, journal_worker::Pending)>,
    blocked: Option<Error>,
    finished: bool,
    started: bool,
    bound: Option<Arc<ConsentBound>>,
}
fn marker_error(error: MarkerError) -> Error {
    Error::Window(crate::table::nonce_windows::Error::Marker(error))
}
impl Ledger {
    /// Capture before any capacity or consent effect. A new approval retains
    /// its exact authorization; an existing approval is read from this opening.
    pub(crate) fn prepare_proposer(
        &self,
        plan: &PreparedProposal,
        authorization: Option<ExactAuthorization>,
        lane: journal_worker::Reservation,
        marker: Option<Arc<dyn NonceMarker>>,
        live: Weak<()>,
    ) -> Result<ProposerPreparation, Error> {
        let txid = plan.txid().map_err(|_| Error::Binding)?;
        let authorization = authorization
            .map(|a| self.checked_local_authorization(&a))
            .transpose()?;
        if let Some(auth) = &authorization {
            if auth.txid != txid
                || auth.recovered
                || auth.state != LatchState::Signing
                || self.exact_authorization(&txid)?.is_some()
                || auth.baseline_commitment != plan.baseline()
                || auth.review_commitment != plan.review().map_err(|_| Error::Binding)?
            {
                return Err(Error::Binding);
            }
        }
        let host = if authorization.is_some() {
            crate::table::fixed_proposing::approval_host_with_marker(
                self,
                &txid,
                marker.as_deref(),
            )?
        } else if let Some(p) = self.fixed_proposer_for_payment(&txid, plan.profile().proposer)? {
            p.host_binding
        } else {
            self.fixed_payment(&txid)?
                .and_then(|p| p.proposer_host)
                .ok_or(Error::Binding)?
        };
        if host == [0; 32] {
            return Err(Error::Binding);
        }
        let members = u8::try_from(plan.profile().owners.len()).map_err(|_| Error::Binding)?;
        Ok(ProposerPreparation {
            owner: self.barriers.clone(),
            _lease: self.store.lease.clone(),
            read: self.protocol_read(|_| Ok(()))?,
            live,
            plan: plan.clone(),
            authorization,
            host,
            marker,
            sequence: Sequence::consent(members).map_err(|_| Error::Binding)?,
            lane: Some(lane),
            pending: None,
            blocked: None,
            finished: false,
            started: false,
            bound: None,
        })
    }
}
impl ProposerPreparation {
    pub(crate) fn txid(&self) -> Txid {
        self.plan.txid().expect("captured plan transaction")
    }
    #[cfg(test)]
    pub(crate) fn worker_id(&self) -> Option<std::thread::ThreadId> {
        self.lane
            .as_ref()
            .map(journal_worker::Reservation::worker_id)
    }
    #[cfg(test)]
    pub(crate) fn pending_action(&self) -> Option<Action> {
        self.pending.as_ref().map(|(r, _, _)| r.action())
    }
    pub(crate) fn ready(&mut self) -> bool {
        self.pending
            .as_mut()
            .is_none_or(|(_, _, pending)| pending.ready())
    }
    pub(crate) fn restrict_consent(
        &mut self,
        deadline: crate::elapsed::Deadline,
        admission: Arc<dyn crate::store::TallyStorageAdmission + Send + Sync>,
    ) -> Result<Option<ConsentGuard>, LedgerError> {
        if self.authorization.is_none() {
            return Ok(None);
        }
        if self.bound.is_some() || self.started || self.pending.is_some() || self.finished {
            return Err(LedgerError::ContextMismatch);
        }
        let bound = Arc::new(ConsentBound::new(deadline, admission));
        self.bound = Some(bound.clone());
        Ok(Some(ConsentGuard(bound)))
    }
    pub(crate) fn poll(
        &mut self,
        ledger: &mut Ledger,
    ) -> Poll<Result<Option<ProposerOutcome>, Error>> {
        if !Arc::ptr_eq(&self.owner, &ledger.barriers) || self.finished {
            return Poll::Ready(Err(Error::Binding));
        }
        let result = self.step(ledger);
        if result.is_ready() {
            self.finished = true;
            self.lane = None;
            if let Some(bound) = &self.bound {
                bound.record_completion(ledger, &self.read, self.authorization.as_ref());
            }
        }
        result
    }
    fn step(&mut self, ledger: &mut Ledger) -> Poll<Result<Option<ProposerOutcome>, Error>> {
        match self.step_inner(ledger) {
            Ok(p) => p.map(Ok),
            Err(e) => Poll::Ready(Err(e)),
        }
    }
    fn step_inner(&mut self, ledger: &mut Ledger) -> Result<Poll<Option<ProposerOutcome>>, Error> {
        let live = self
            .live
            .upgrade()
            .filter(|_| self.bound.as_ref().is_none_or(|b| b.is_current()));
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
                Action::Consent if self.authorization.is_some() => {
                    crate::table::cut::Cut::AfterSigningLatched.reached()
                }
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
        if let Some(error) = self.blocked.take() {
            let expected = self.authorization.as_ref().ok_or(Error::Binding)?;
            if ledger.exact_authorization(&self.txid())?.as_ref() != Some(expected)
                || ledger
                    .fixed_payment(&self.txid())?
                    .and_then(|p| p.proposer_host)
                    != Some(self.host)
            {
                return Err(Error::Binding);
            }
            return Ok(Poll::Ready(Some(ProposerOutcome::ApprovedOnly(error))));
        }
        // Revalidate the canonical public result, never manufacture a permit.
        match ledger.prepare_proposer_write(&self.plan, None, self.host)? {
            ProposerWrite::Existing(p) => Ok(Poll::Ready(Some(ProposerOutcome::Prepared(p)))),
            _ => Err(Error::Binding),
        }
    }
    fn admitted_effect(
        &mut self,
        ledger: &mut Ledger,
        action: Action,
    ) -> Result<Option<(Record, JournalAppend)>, Error> {
        let Some(bound) = self.bound.clone() else {
            return self.effect(ledger, action);
        };
        bound.admit(|| self.effect(ledger, action))
    }
    fn effect(
        &mut self,
        ledger: &mut Ledger,
        action: Action,
    ) -> Result<Option<(Record, JournalAppend)>, Error> {
        let txid = self.txid();
        let profile = self.plan.profile();
        let author = profile.proposer;
        if ledger.fixed_work_closed(&txid)? {
            return Err(LedgerError::ProposalClosed.into());
        }
        let mut files = None;
        let record = match action {
            Action::PaymentBudget | Action::Payment | Action::Capacity | Action::Child(_) => ledger
                .preparation_reservation(action, txid, profile, self.plan.baseline(), author)?,
            Action::Consent => {
                let existing = ledger.fixed_proposer_for_payment(&txid, author)?;
                if existing.is_none() {
                    let current = crate::table::fixed_proposing::host_binding_with_marker(
                        ledger,
                        self.marker.as_deref(),
                    );
                    let blocked = match current {
                        Ok(host) if host == self.host => None,
                        Ok(_) => Some(marker_error(MarkerError::Refused)),
                        Err(error) => Some(error),
                    };
                    if let Some(error) = blocked {
                        let Some(authorization) = &self.authorization else {
                            return Err(error);
                        };
                        self.blocked = Some(error);
                        ledger.fixed_payment_authorization(authorization, self.host)?
                    } else {
                        match ledger.prepare_proposer_write(
                            &self.plan,
                            self.authorization.clone(),
                            self.host,
                        )? {
                            ProposerWrite::Existing(_) => None,
                            ProposerWrite::Staged {
                                record,
                                blobs,
                                bytes,
                            } => {
                                files = Some((blobs, bytes));
                                Some(record)
                            }
                        }
                    }
                } else {
                    match ledger.prepare_proposer_write(
                        &self.plan,
                        self.authorization.clone(),
                        self.host,
                    )? {
                        ProposerWrite::Existing(_) => None,
                        _ => return Err(Error::Binding),
                    }
                }
            }
            _ => return Err(Error::Binding),
        };
        let Some(record) = record else {
            return Ok(None);
        };
        let mut append = ledger.prepare_spending_append(action, &record)?;
        if let Some((blobs, bytes)) = files {
            append = append.with_proposer_blob(blobs, bytes)?;
        }
        Ok(Some((record, append)))
    }
}
