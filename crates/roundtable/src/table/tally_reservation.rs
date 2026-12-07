//! Staged whole-vector reservation. Public facts cross yields, never custody.
//! Reconciliation, durable binding and claims are separate retained stages.
//! Domain authentication still has remaining C10 effects.
use super::*;
use crate::store::orderings::{ClaimSpec, NonceClaims};

struct Candidate {
    plan: Plan,
    state: State,
    history: Id,
    policy: Policy,
    view: View,
    headers: Vec<Header>,
    // Exact canonical public offers authenticated during preparation. This
    // proof belongs only to this original candidate, not to a nonce authority.
    offers: Vec<Vec<u8>>,
    episode: Arc<()>,
}
pub(crate) struct ReservationFlight {
    claims: Option<NonceClaims>,
    candidate: Option<Candidate>,
    failure: Option<Error>,
}
/// Durable claim facts, retaining the original worker and lease until live
/// admission. These facts alone cannot construct a private signing permit.
pub(crate) struct ClaimedVector {
    claims: NonceClaims,
    candidate: Candidate,
}
impl Candidate {
    fn current<L: RelayLink>(&self, exchange: &Exchange<L>) -> bool {
        exchange.accepts_reservation(&self.episode)
            && exchange.runtime() == self.state.runtime
            && exchange.attempt() == self.state.attempt
    }
    fn admit_public<L: RelayLink>(
        &self,
        ledger: &Ledger,
        exchange: &Exchange<L>,
        current_view: &View,
    ) -> Result<(), Error> {
        if !self.current(exchange) || ledger.history_identity() != self.history {
            return Err(Error::Closed);
        }
        let (policy, author, head) = exchange
            .recovered_signing(ledger)
            .map_err(|_| Error::Closed)?;
        if policy != self.policy
            || author != self.plan.author
            || !ledger.tally_private_policy_allowed(self.state.policy)?
        {
            return Err(Error::Closed);
        }
        if self.headers.len() != self.state.bindings.len()
            || self.offers.len() != self.state.bindings.len()
        {
            return Err(Error::Binding);
        }
        let supply = ledger.tally_supply()?;
        for ((binding, header), bytes) in self
            .state
            .bindings
            .iter()
            .zip(&self.headers)
            .zip(&self.offers)
        {
            self.view
                .private_eligible(header, &policy)
                .map_err(|_| Error::Chain)?;
            current_view
                .private_eligible(header, &policy)
                .map_err(|_| Error::Chain)?;
            let local = supply.windows.get(&binding.header).ok_or(Error::Binding)?;
            if local.retired
                || local.activated.is_none()
                || local.allocation != binding.allocation
                // Read the current protected supply and match the entire
                // verified offer, including its signature and nonce points.
                // Availability, allocation and both chain gates stay live.
                || local.offer != *bytes
                || !head.windows.iter().any(|w| {
                    w.header == binding.header
                        && w.count == header.count
                        && w.unavailable & binding.mask == 0
                })
            {
                return Err(Error::Consumed);
            }
        }
        Ok(())
    }
    fn admit<L: RelayLink>(
        &self,
        ledger: &Ledger,
        exchange: &Exchange<L>,
        current_view: &View,
    ) -> Result<(), Error> {
        self.admit_public(ledger, exchange, current_view)?;
        let act = ledger.fixed_act(self.plan.id().map_err(|_| Error::Binding)?)?;
        if act.plan != self.plan || act.tally.as_ref() != Some(&self.state) || act.result.is_some()
        {
            return Err(Error::Consumed);
        }
        fixed_signing::authority(ledger, &act)?;
        Ok(())
    }
}
impl ReservationFlight {
    pub(crate) fn ready(&mut self) -> bool {
        self.claims.as_mut().is_none_or(NonceClaims::ready)
    }
    pub(crate) fn poll<L: RelayLink>(
        &mut self,
        ledger: &mut Ledger,
        marker: &dyn NonceMarker,
        exchange: Option<&Exchange<L>>,
        current_view: Option<&View>,
    ) -> Poll<Result<Option<ClaimedVector>, Error>> {
        // Avoid host pacing between already-ready effects, but never between
        // a consume and its own admission: poll_one rechecks original live
        // gates before each consume. Actual journal waits yield immediately.
        // This bounds admission, not an individual atomic host effect's time.
        let until = crate::clock::Instant::now() + Duration::from_millis(10);
        for step in 0..8 {
            if step > 0 && (crate::clock::Instant::now() >= until || !self.ready()) {
                break;
            }
            match self.poll_one(ledger, marker, exchange, current_view) {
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
        current_view: Option<&View>,
    ) -> Poll<Result<Option<ClaimedVector>, Error>> {
        let Some(claims) = self.claims.as_mut() else {
            return Poll::Ready(Err(Error::Consumed));
        };
        if !claims.owns(ledger) {
            return Poll::Ready(Err(LedgerError::ContextMismatch.into()));
        }
        let candidate = self
            .candidate
            .as_ref()
            .expect("candidate accompanies claims");
        // Cancellation cannot discard an owed append, or read SQL ahead of it.
        if !exchange.is_some_and(|exchange| candidate.current(exchange)) {
            claims.stop();
        } else if claims.needs_admission() {
            candidate.view.trace_supply("vector-claim-admit");
            let admitted = current_view.ok_or(Error::Chain).and_then(|view| {
                candidate.admit(ledger, exchange.expect("current exchange"), view)
            });
            if let Err(error) = admitted {
                self.failure = Some(error);
                claims.stop();
            }
        }
        match claims.poll(ledger, marker) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(result) => {
                let claims = self.claims.take().expect("checked claims");
                let candidate = self.candidate.take().expect("checked candidate");
                let complete = match result {
                    Ok(complete) => complete,
                    Err(error) => return Poll::Ready(Err(error.into())),
                };
                if let Some(error) = self.failure {
                    return Poll::Ready(Err(error));
                }
                if !complete || !exchange.is_some_and(|exchange| candidate.current(exchange)) {
                    return Poll::Ready(Ok(None));
                }
                candidate.view.trace_supply("vector-claims-ready");
                Poll::Ready(Ok(Some(ClaimedVector { claims, candidate })))
            }
        }
    }
}
impl ClaimedVector {
    /// Scheduling only; the original public/private admission gates still run.
    pub(crate) fn original_observation_live(&self) -> bool {
        self.candidate.view.tip().is_ok()
    }
    #[cfg(test)]
    pub(crate) fn test_view(&self) -> &View {
        &self.candidate.view
    }
    pub(crate) fn finish<L: RelayLink>(
        mut self,
        ledger: &Ledger,
        exchange: &Exchange<L>,
        current_view: &View,
    ) -> Result<(Reserved, journal_worker::Reservation), Error> {
        if !self.claims.owns(ledger) {
            return Err(LedgerError::ContextMismatch.into());
        }
        self.candidate.view.trace_supply("vector-claimed");
        self.candidate.admit(ledger, exchange, current_view)?;
        let id = self.candidate.plan.id().map_err(|_| Error::Binding)?;
        let windows = ledger.nonce_windows()?;
        for binding in &self.candidate.state.bindings {
            if !windows.windows.get(&binding.allocation).is_some_and(|w| {
                w.retired.is_none()
                    && w.claimed_by(Claim {
                        mask: binding.mask,
                        owner: self.candidate.plan.manifest,
                        transcript: id,
                    })
            }) {
                return Err(Error::Consumed);
            }
        }
        let lane = self.claims.take_lane(ledger)?;
        let Candidate {
            plan,
            state,
            history,
            policy,
            ..
        } = self.candidate;
        Ok((
            Reserved {
                plan,
                state,
                history,
                policy,
            },
            lane,
        ))
    }
}

#[cfg(test)]
pub(crate) fn reserve<L: RelayLink>(
    ledger: &mut Ledger,
    marker: &dyn NonceMarker,
    exchange: &Exchange<L>,
    request: Request<'_>,
    signer: Signer<'_, '_>,
) -> Result<Reserved, Error> {
    let view = request.view.clone();
    let mut flight = prepare_reservation(
        ledger,
        marker,
        exchange,
        request,
        signer,
        journal_worker::Reservation::new()?,
    )?;
    loop {
        match flight.poll(ledger, marker, Some(exchange), Some(&view)) {
            Poll::Ready(result) => {
                return result?
                    .ok_or(Error::Closed)?
                    .finish(ledger, exchange, &view)
                    .map(|(reserved, _)| reserved)
            }
            Poll::Pending => std::thread::sleep(Duration::from_millis(1)),
        }
    }
}

#[path = "tally_reservation_prepare.rs"]
mod preparation;
pub(crate) use preparation::{prepare_vector, BindingFlight, PreparationFlight, ReconciledVector};

/// Compatibility fixture drain. Production preparation is already durable;
/// this test-only route explicitly prepares it before capturing the revision.
#[cfg(test)]
pub(crate) fn prepare_reservation<L: RelayLink>(
    ledger: &mut Ledger,
    marker: &dyn NonceMarker,
    exchange: &Exchange<L>,
    request: Request<'_>,
    signer: Signer<'_, '_>,
    lane: journal_worker::Reservation,
) -> Result<ReservationFlight, Error> {
    let author = exchange
        .recovered_signing(ledger)
        .map_err(|_| Error::Closed)?
        .1;
    ledger.prepare_test_tally_act(request.checked, author, request.groups)?;
    let mut flight = prepare_vector(
        ledger,
        exchange,
        Request {
            checked: request.checked,
            groups: request.groups,
            evidence: request.evidence,
            view: request.view,
        },
        Signer {
            source: signer.source,
            domain: signer.domain,
        },
        lane,
    )?;
    let mut binding = loop {
        match flight.poll(ledger, marker, Some(exchange)) {
            Poll::Ready(result) => {
                break result?.ok_or(Error::Closed)?.bind(
                    ledger,
                    exchange,
                    request.checked,
                    request.groups,
                    request.view,
                    signer.domain,
                )?;
            }
            Poll::Pending => std::thread::sleep(Duration::from_millis(1)),
        }
    };
    loop {
        match binding.poll(ledger, Some(exchange), Some(request.view)) {
            Poll::Ready(result) => return result?.ok_or(Error::Closed),
            Poll::Pending => std::thread::sleep(Duration::from_millis(1)),
        }
    }
}
