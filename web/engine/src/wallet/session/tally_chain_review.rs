//! Pair a selected proposal's successful input check with its missing Tally
//! reading on the same evidence lease, before public repair owns another turn.
use super::*;
use crate::wallet::{electrum_transport::ElectrumLease, network_runtime::ExecutionToken};
use roundtable::table::member::SpendError;

pub(in crate::wallet::session) struct InputReview<'a> {
    payment: Txid,
    acquisition: u64,
    endpoint: &'a str,
    heights: Vec<u32>,
    lease: ElectrumLease,
    deadline: NativeDeadline,
    _reservation: Arc<()>,
}

impl ObservedChain {
    pub(in crate::wallet::session) fn review_inputs_actionable(&self, payment: &Txid) -> bool {
        self.observations
            .get(payment)
            .is_some_and(|(inputs, observation)| {
                self.fresh(payment)
                    && observation.is_fresh
                    && observation.confirmations == 0
                    && observation.spender.is_none()
                    && self.inputs_actionable(inputs)
            })
    }
}

impl BackendConnection {
    fn review_endpoint(&self, endpoint: &str, network: BrowserNetwork) -> bool {
        self.tally_endpoint
            .as_ref()
            .is_some_and(|(n, e)| *n == network && e == endpoint)
    }

    fn reserve_input_read(&mut self, endpoint: &str, network: BrowserNetwork) -> Option<Arc<()>> {
        let now = Instant::now();
        if self.tally_pending.is_some()
            || self.tally_read_owner.strong_count() != 0
            || self.tally_retry_at.is_some_and(|retry| now < retry)
            || !self.review_endpoint(endpoint, network)
        {
            return None;
        }
        self.tally_retry_at = Some(now + core::MAX_AGE);
        Some(self.hold_tally_read())
    }
}

impl Observation {
    fn matches_input_tip(&self, chain: &ObservedChain) -> bool {
        self.view()
            .and_then(View::tip)
            .is_ok_and(|tip| Some(tip.hash) == chain.tip)
    }
}

impl SessionState {
    pub(in crate::wallet::session) fn observe_relay_tally(
        &mut self,
        sample: &Observation,
    ) -> Result<(), BrowserError> {
        if let Ok(view) = sample.view() {
            self.member
                .observe_tally_chain(view.clone())
                .map_err(core_error)?;
            self.tally_projection.chain_observed();
            if self.tally_projection.waiting_review().is_some()
                && sample.matches_input_tip(&self.chain)
            {
                self.project_waiting_review()?;
            }
        }
        Ok(())
    }
}

impl<'a> InputReview<'a> {
    /// A history pass can carry forward other payments' still-fresh facts.
    /// Only inputs actually checked in this lease's phase can request its use.
    pub(in crate::wallet::session) fn checked_inputs(
        chain: &ObservedChain,
        payment: &Txid,
        phase: NativeDeadline,
    ) -> bool {
        chain
            .observed_at
            .get(payment)
            .is_some_and(|at| phase.remaining_at(at.started_at()).is_ok())
            && chain.review_inputs_actionable(payment)
    }

    pub(in crate::wallet::session) fn capture(
        state: &mut SessionState,
        backend: &Mutex<BackendConnection>,
        payment: Txid,
        lease: ElectrumLease,
        endpoint: &'a str,
        deadline: NativeDeadline,
    ) -> Result<Option<Self>, BrowserError> {
        if state.tally_projection.waiting_review() != Some(payment)
            || state.local_continuation_ready()
            || !state.member.tally_chain_read_available()
            || lease.check().is_err()
        {
            return Ok(None);
        }
        if !state
            .member
            .tally_chain_refresh_needed()
            .map_err(core_error)?
        {
            // With an existing view the ordinary projection already assessed
            // these inputs, except when a public read retained the rows.
            if state.delivery_read_priority()? {
                state.project_waiting_review()?;
            }
            return Ok(None);
        }
        let Some(heights) = state.member.tally_chain_heights().map_err(core_error)? else {
            return Ok(None);
        };
        let mut backend = backend
            .lock()
            .map_err(|_| invalid("backend worker is unavailable"))?;
        let Some(reservation) = backend.reserve_input_read(endpoint, lease.exact_network()) else {
            return Ok(None);
        };
        Ok(Some(Self {
            payment,
            acquisition: state.acquisition_generation,
            heights,
            endpoint,
            lease,
            deadline,
            _reservation: reservation,
        }))
    }

    pub(in crate::wallet::session) fn read(
        self,
        context: &super::super::relay_delivery::Context,
        owner: &ExecutionToken,
        until: Option<NativeDeadline>,
    ) -> Result<(), BrowserError> {
        let network = self.lease.exact_network();
        let sample = acquire(
            &self.lease,
            &network.roundtable().negotiation_chain(),
            &self.heights,
            self.deadline,
            owner,
        );
        let checked = self.lease.check();
        drop(self.lease);
        owner.check()?;
        let (Ok(sample), Ok(())) = (sample, checked) else {
            // The input result was already applied. The original retry floor
            // and the ordinary relay request remain in force after a failed read.
            return Ok(());
        };
        let mut state = context.chain_state(until, Some(owner))?;
        let _permit = owner.begin()?;
        if state.acquisition_generation != self.acquisition
            || state.tally_projection.waiting_review() != Some(self.payment)
            || state.protocol_storage_pending()
            || state.wallet_open.pending()
            || !state.member.tally_chain_read_available()
            || self.deadline.remaining().is_err()
        {
            return Ok(());
        }
        let Ok(view) = sample.view() else {
            return Ok(());
        };
        if !sample.matches_input_tip(&state.chain)
            || !state.chain.review_inputs_actionable(&self.payment)
            || state
                .member
                .tally_chain_heights()
                .map_err(core_error)?
                .as_ref()
                != Some(&self.heights)
        {
            return Ok(());
        }
        let mut backend = context
            .backend
            .lock()
            .map_err(|_| invalid("backend worker is unavailable"))?;
        if !backend.review_endpoint(self.endpoint, network) {
            return Ok(());
        }
        match state.member.observe_tally_chain(view.clone()) {
            Ok(()) => backend.tally_retry_at = None,
            Err(SpendError::StaleChain) => return Ok(()),
            Err(error) => return Err(core_error(error)),
        }
        drop(backend);
        state.tally_projection.take_review_chain_request();
        state.tally_projection.chain_observed();
        state.project_waiting_review()
    }
}
