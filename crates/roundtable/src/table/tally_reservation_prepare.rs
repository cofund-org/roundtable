//! Entire selected-vector reconciliation before durable binding or any consume.
use super::*;
use crate::{
    motion::{nonce_window::Descriptor, signing_layout::Profile},
    store::orderings::{NonceEvidence, TallyPrivateAppend},
};
use roundtable_core::runtime::nonce_evidence::Outcome;

struct Draft {
    candidate: Candidate,
    descriptors: Vec<Descriptor>,
    profile: Profile,
    payment_facts: Id,
    baseline: Id,
    evidence: Vec<u8>,
}
pub(crate) struct PreparationFlight {
    draft: Option<Draft>,
    evidence: Option<NonceEvidence>,
    at: usize,
    next: bool,
    started: bool,
    stopped: bool,
}
/// Not permission: the original revision, Checked facts, live source and actual
/// authenticated nonce domain must still stand before binding the vector.
pub(crate) struct ReconciledVector {
    draft: Draft,
    evidence: NonceEvidence,
}
impl PreparationFlight {
    pub(crate) fn ready(&mut self) -> bool {
        self.evidence.as_mut().is_none_or(NonceEvidence::ready)
    }
    pub(crate) fn poll<L: RelayLink>(
        &mut self,
        ledger: &mut Ledger,
        marker: &dyn NonceMarker,
        exchange: Option<&Exchange<L>>,
    ) -> Poll<Result<Option<ReconciledVector>, Error>> {
        // Ready reads share a bounded worker slice. Preserve every original
        // revision/owner check, and yield at real journal waits. Reconciliation
        // still cannot bind, consume or authorize private computation.
        let until = crate::clock::Instant::now() + Duration::from_millis(10);
        for step in 0..8 {
            if step > 0 && (crate::clock::Instant::now() >= until || !self.ready()) {
                break;
            }
            match self.poll_one(ledger, marker, exchange) {
                Poll::Pending => {}
                result => return result,
            }
        }
        Poll::Pending
    }
    fn poll_one<L: RelayLink>(
        &mut self,
        ledger: &mut Ledger,
        marker: &dyn NonceMarker,
        exchange: Option<&Exchange<L>>,
    ) -> Poll<Result<Option<ReconciledVector>, Error>> {
        let Some(evidence) = self.evidence.as_mut() else {
            return Poll::Ready(Err(Error::Consumed));
        };
        if !evidence.owns(ledger) {
            return Poll::Ready(Err(LedgerError::ContextMismatch.into()));
        }
        let draft = self.draft.as_ref().expect("draft accompanies evidence");
        self.stopped |= !exchange.is_some_and(|exchange| draft.candidate.current(exchange));
        if self.stopped && (!self.started || self.next) {
            self.draft = None;
            self.evidence = None;
            return Poll::Ready(Ok(None));
        }
        if self.next {
            let descriptor = &draft.descriptors[self.at];
            if let Err(error) =
                evidence.continue_reconciliation(ledger, descriptor.id(), descriptor.scope.clone())
            {
                self.draft = None;
                self.evidence = None;
                return Poll::Ready(Err(error.into()));
            }
            self.next = false;
            self.started = false;
            return Poll::Pending;
        }
        self.started = true;
        let outcome = match evidence.poll(ledger, Some(marker)) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(outcome) => outcome,
        };
        let window = match outcome {
            Ok(Outcome::Window(window)) => window,
            Ok(_) => {
                self.draft = None;
                self.evidence = None;
                return Poll::Ready(Err(Error::Binding));
            }
            Err(error) => {
                self.draft = None;
                self.evidence = None;
                return Poll::Ready(Err(error.into()));
            }
        };
        if self.stopped {
            self.draft = None;
            self.evidence = None;
            return Poll::Ready(Ok(None));
        }
        let draft = self.draft.as_ref().expect("checked draft");
        if window.descriptor != draft.descriptors[self.at]
            || window.retired.is_some()
            || window.used() & draft.candidate.state.bindings[self.at].mask != 0
        {
            self.draft = None;
            self.evidence = None;
            return Poll::Ready(Err(Error::Consumed));
        }
        self.at += 1;
        if self.at == draft.descriptors.len() {
            draft.candidate.view.trace_supply("vector-reconciled");
            return Poll::Ready(Ok(Some(ReconciledVector {
                draft: self.draft.take().expect("checked draft"),
                evidence: self.evidence.take().expect("checked evidence"),
            })));
        }
        self.next = true;
        Poll::Pending
    }
}
impl ReconciledVector {
    /// Scheduling only. Observe the original clock/source without renewing,
    /// consuming or authorizing this vector, even if the current view is absent.
    pub(crate) fn original_observation_live(&self) -> bool {
        self.draft.candidate.view.tip().is_ok()
    }
    #[cfg(test)]
    pub(crate) fn test_view(&self) -> &View {
        &self.draft.candidate.view
    }
    pub(crate) fn bind<L: RelayLink>(
        self,
        ledger: &mut Ledger,
        exchange: &Exchange<L>,
        checked: &Checked,
        groups: &[u32],
        view: &View,
        domain: &nonce_domain::Secret,
    ) -> Result<BindingFlight, Error> {
        if !self.evidence.owns(ledger) {
            return Err(LedgerError::ContextMismatch.into());
        }
        let c = &self.draft.candidate;
        c.view.trace_supply("vector-bind");
        if checked
            .plan(c.plan.author, groups)
            .map_err(|_| Error::Binding)?
            != c.plan
            || checked.profile() != &self.draft.profile
            || checked.payment_facts() != self.draft.payment_facts
            || checked.baseline() != self.draft.baseline
            || c.headers.iter().any(|header| header.domain != domain.id())
        {
            return Err(Error::Binding);
        }
        c.admit_public(ledger, exchange, view)?;
        self.draft.unclaimed(ledger)?;
        // Validate the original revision before any binding mutation. The same
        // lease survives this handoff and the same worker proceeds to claims.
        let (read, lane) = self.evidence.into_reconciliation(ledger)?;
        let binding = ledger.prepare_tally_bind_private(
            checked,
            c.plan.author,
            groups,
            &self.draft.evidence,
            c.state.clone(),
            read,
            lane,
        )?;
        Ok(BindingFlight {
            draft: Some(self.draft),
            binding,
            stopped: false,
        })
    }
}
impl Draft {
    fn unclaimed(&self, ledger: &Ledger) -> Result<(), Error> {
        let windows = ledger.nonce_windows()?;
        for (binding, descriptor) in self.candidate.state.bindings.iter().zip(&self.descriptors) {
            if !windows
                .windows
                .get(&binding.allocation)
                .is_some_and(|window| {
                    window.descriptor == *descriptor
                        && window.retired.is_none()
                        && window.used() & binding.mask == 0
                })
            {
                return Err(Error::Consumed);
            }
        }
        Ok(())
    }
}
/// The owed Bound append survives closure. Only the original live exchange
/// with both eligible observations may advance its exact vector into claims.
pub(crate) struct BindingFlight {
    draft: Option<Draft>,
    binding: TallyPrivateAppend,
    stopped: bool,
}
impl BindingFlight {
    pub(crate) fn ready(&mut self) -> bool {
        self.binding.ready()
    }
    pub(crate) fn poll<L: RelayLink>(
        &mut self,
        ledger: &mut Ledger,
        exchange: Option<&Exchange<L>>,
        view: Option<&View>,
    ) -> Poll<Result<Option<ReservationFlight>, Error>> {
        if !self.binding.owns(ledger) {
            return Poll::Ready(Err(LedgerError::ContextMismatch.into()));
        }
        let Some(draft) = self.draft.as_ref() else {
            return Poll::Ready(Err(Error::Consumed));
        };
        self.stopped |= !exchange.is_some_and(|exchange| draft.candidate.current(exchange));
        let lane = match self.binding.poll(ledger) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => {
                self.draft = None;
                return Poll::Ready(Err(error.into()));
            }
            Poll::Ready(Ok(lane)) => lane,
        };
        let draft = self.draft.take().expect("checked draft");
        if self.stopped {
            return Poll::Ready(Ok(None));
        }
        Poll::Ready(
            Self::claims(
                draft,
                ledger,
                exchange.expect("current exchange"),
                view,
                lane,
            )
            .map(Some),
        )
    }
    fn claims<L: RelayLink>(
        draft: Draft,
        ledger: &Ledger,
        exchange: &Exchange<L>,
        view: Option<&View>,
        lane: journal_worker::Reservation,
    ) -> Result<ReservationFlight, Error> {
        let c = &draft.candidate;
        c.view.trace_supply("vector-bound");
        // Adoption establishes a fact, not permission. Recheck all gates and
        // all windows before even constructing the first claim operation.
        c.admit(ledger, exchange, view.ok_or(Error::Chain)?)?;
        draft.unclaimed(ledger)?;
        let id = c.plan.id().map_err(|_| Error::Binding)?;
        let specs = c
            .state
            .bindings
            .iter()
            .zip(draft.descriptors)
            .map(|(binding, descriptor)| ClaimSpec {
                descriptor,
                claim: Claim {
                    mask: binding.mask,
                    owner: c.plan.manifest,
                    transcript: id,
                },
                act: Some(id),
            })
            .collect();
        let claims = ledger.prepare_nonce_claims(specs, lane)?;
        Ok(ReservationFlight {
            claims: Some(claims),
            candidate: Some(draft.candidate),
            failure: None,
        })
    }
}

pub(crate) fn prepare_vector<L: RelayLink>(
    ledger: &mut Ledger,
    exchange: &Exchange<L>,
    request: Request<'_>,
    signer: Signer<'_, '_>,
    lane: journal_worker::Reservation,
) -> Result<PreparationFlight, Error> {
    request.view.trace_supply("vector-prepare");
    let (policy, author, head) = exchange
        .recovered_signing(ledger)
        .map_err(|_| Error::Closed)?;
    if !ledger.tally_private_policy_allowed(policy.id().map_err(|_| Error::Binding)?)? {
        return Err(Error::Closed);
    }
    let plan = request
        .checked
        .plan(author, request.groups)
        .map_err(|_| Error::Binding)?;
    let id = plan.id().map_err(|_| Error::Binding)?;
    if request.checked.manifest().version().ok() != Some(2)
        || request.checked.profile().wallet != policy.wallet
        || request.checked.profile().configuration != policy.configuration
    {
        return Err(Error::Binding);
    }
    if ledger
        .fixed_act_lookup(id)?
        .is_some_and(|a| a.result.is_some() || a.tally.is_some())
    {
        return Err(Error::Consumed);
    }
    if request.evidence.is_empty()
        || request.evidence.len() > crate::store::blob_format::Kind::FixedEvidence.limit()
    {
        return Err(Error::Binding);
    }
    let supply = ledger.tally_supply()?;
    let mut bindings = Vec::new();
    let mut headers = Vec::new();
    let mut offers = Vec::new();
    for (handle, mask) in &plan.claims {
        let offer = request
            .checked
            .manifest()
            .offers
            .iter()
            .find(|o| o.id().ok() == Some(*handle))
            .ok_or(Error::Binding)?;
        let ManifestOffer::Tally(offer) = offer else {
            return Err(Error::Binding);
        };
        let header = offer.header.id().map_err(|_| Error::Binding)?;
        let local = supply.windows.get(&header).ok_or(Error::Binding)?;
        let stored = local.decoded().map_err(|_| Error::Binding)?;
        if local.retired
            || local.activated.is_none()
            || offer.header.owner != author
            // Both offers have already passed canonical decoding and proof
            // verification. Compare every unsigned field without re-parsing
            // their curve points solely to encode them again.
            || stored.header != offer.header
            || stored.pairs != offer.pairs
            || stored.tags != offer.tags
            || !head.windows.iter().any(|w| {
                w.header == header && w.count == offer.header.count && w.unavailable & mask == 0
            })
        {
            return Err(Error::Binding);
        }
        request
            .view
            .private_eligible(&offer.header, &policy)
            .map_err(|_| Error::Chain)?;
        signer
            .source
            .validate_tally_offer(offer, &policy, signer.domain)
            .map_err(|_| Error::Crypto)?;
        bindings.push(Binding {
            header,
            allocation: local.allocation,
            mask: *mask,
        });
        headers.push(stored.header);
        offers.push(local.offer.clone());
    }
    let components = request
        .checked
        .tally_components(&plan, &bindings)
        .map_err(|_| Error::Binding)?;
    let state = State {
        runtime: exchange.runtime(),
        attempt: exchange.attempt(),
        policy: policy.id().map_err(|_| Error::Binding)?,
        owner: policy.roster[author as usize].0,
        bindings,
        components,
        confirmed: None,
        entered: 0,
        saved: vec![],
    };
    let descriptors = state
        .bindings
        .iter()
        .map(|binding| {
            supply.windows[&binding.header]
                .descriptor()
                .map_err(|_| Error::Binding)
        })
        .collect::<Result<Vec<_>, _>>()?;
    if descriptors.is_empty() || !state.valid(&plan) {
        return Err(Error::Binding);
    }
    let evidence = ledger.prepare_nonce_reconciliation(
        descriptors[0].id(),
        descriptors[0].scope.clone(),
        lane,
    )?;
    Ok(PreparationFlight {
        draft: Some(Draft {
            candidate: Candidate {
                plan,
                state,
                history: ledger.history_identity(),
                policy,
                view: request.view.clone(),
                headers,
                offers,
                episode: exchange.reservation_episode(),
            },
            descriptors,
            profile: request.checked.profile().clone(),
            payment_facts: request.checked.payment_facts(),
            baseline: request.checked.baseline(),
            evidence: request.evidence.to_vec(),
        }),
        evidence: Some(evidence),
        at: 0,
        next: false,
        started: false,
        stopped: false,
    })
}
