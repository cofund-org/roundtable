//! Exact review preflight and chain acquisition, separate from protocol effects.
use super::*;
use crate::wallet::session::{
    approve_spend_error, check_preflight_current, proposals, ElectrumChain, LocalWalletView,
    ObservedChain,
};
use roundtable::elapsed::Deadline as NativeDeadline;

use roundtable::table::member::{SpendError, TallyProposalReadiness};

pub(super) struct Request {
    pub(super) endpoint: String,
    review: Arc<BrowserTableReview>,
    acknowledgement: Option<[u8; 32]>,
    approval: bool,
}
impl Request {
    pub(super) fn capture(ready: &admission::Ready) -> Result<Self, BrowserError> {
        let (endpoint, acknowledgement, approval) = match &ready.command {
            AppCommand::Approve {
                endpoint,
                acknowledgement,
            } => (endpoint, acknowledgement, true),
            AppCommand::Resume {
                endpoint,
                acknowledgement,
            } => (endpoint, acknowledgement, false),
            _ => return Err(stopped()),
        };
        crate::wallet::validate_electrum_endpoint(endpoint)?;
        Ok(Self {
            endpoint: endpoint.clone(),
            review: ready
                .review
                .clone()
                .ok_or_else(|| invalid("command requires the retained review"))?,
            acknowledgement: proposals::parse_ack(acknowledgement.as_deref())?,
            approval,
        })
    }
}
pub(super) struct Captured {
    pub(super) request: Arc<Request>,
    pub(super) network: crate::wallet::BrowserNetwork,
    evidence: LocalWalletView,

    pub(super) tally_heights: Option<Vec<u32>>,
}
/// What one capture pass gives the command.
pub(super) enum Capture {
    Captured(Arc<Captured>),
    /// A browser could not wait for storage or a turn before anything was
    /// captured: the same request goes back to the command's next poll.
    NotYet(Arc<Request>),
}

pub(super) struct Acquired {
    request: Arc<Request>,
    chain: ObservedChain,

    pub(super) tally: Option<crate::wallet::session::tally_chain::Observation>,
    pub(super) epoch: crate::wallet::electrum_transport::EvidenceEpoch,
    pub(super) deadline: NativeDeadline,
}
impl Source {
    pub(super) fn phase_current(&self) -> Result<(), BrowserError> {
        self.current()?;
        if self.phase_deadline.remaining().is_err() {
            return Err(crate::wallet::network_runtime::ExecutionError::Deadline.into());
        }
        Ok(())
    }
    pub(super) fn capture(&self, request: Arc<Request>) -> Result<Capture, BrowserError> {
        loop {
            self.phase_current()?;
            if let Some(mut state) = try_guard(&self.state)? {
                self.phase_current()?;
                // Capture the exact nonce creation heights only from a usable
                // opening. Prior storage retains its own owner and consumes this
                // command's original budget; it never triggers another attempt.
                let wait = state.storage_wait(&self.state, Settle::Wallet)?;
                if wait != StorageWait::Settled {
                    if wait.wait(state, Duration::from_millis(5)).is_err() {
                        return Ok(Capture::NotYet(request));
                    }
                    continue;
                }

                let tally_heights = state.member.tally_chain_heights().map_err(core_error)?;
                let wallet = state.require_wallet()?;
                let evidence = state.evidence.clone();

                drop(state);
                let network = wallet.network()?;
                self.phase_current()?;
                return Ok(Capture::Captured(Arc::new(Captured {
                    request,
                    network,
                    evidence,

                    tally_heights,
                })));
            }
            if crate::wallet::wait::pause(Duration::from_millis(5)).is_err() {
                return Ok(Capture::NotYet(request));
            }
        }
    }
    pub(super) fn acquire(&self, captured: Arc<Captured>) -> Result<Acquired, BrowserError> {
        self.phase_current()?;
        // This lease's operation token is cleared when returned to the idle
        // pool. It is not a lasting wallet or relay execution binding.
        let client = crate::wallet::electrum_transport::ElectrumLease::acquire(
            &captured.request.endpoint,
            captured.network,
            crate::wallet::electrum_transport::Role::Evidence,
            &self.token,
            self.phase_deadline,
            true,
        )?;
        let reader = ElectrumChain {
            developer_log: self.log.clone(),
            client: &client,
            wallet: captured.evidence.clone(),
            deadline: self.phase_deadline,
            remaining_requests: Cell::new(256),
            input_facts: Default::default(),
        };
        let chain = ObservedChain::for_approval(&reader, captured.request.review.review.payment()?)
            .ok_or_else(|| invalid("fresh Bitcoin input evidence is unavailable"))?;

        let tally = captured
            .tally_heights
            .as_ref()
            .map(|heights| {
                crate::wallet::session::tally_chain::acquire(
                    &client,
                    &captured.network.roundtable().negotiation_chain(),
                    heights,
                    self.phase_deadline.intersect(
                        NativeDeadline::after(roundtable::table::tally_chain::MAX_AGE)
                            .unwrap_or_else(|_| NativeDeadline::expired()),
                    ),
                    &self.token,
                )
                .map_err(core_error)
            })
            .transpose()?;
        client.check()?;
        let epoch = client.evidence_epoch();
        drop(reader);
        drop(client);

        self.phase_current()?;
        let result = Acquired {
            request: captured.request.clone(),
            chain,

            tally,
            epoch,
            deadline: self.phase_deadline,
        };
        result.current()?;
        Ok(result)
    }
}
impl Acquired {
    pub(super) fn current(&self) -> Result<(), BrowserError> {
        check_preflight_current(&self.epoch, self.deadline)?;

        if let Some(observation) = &self.tally {
            observation.view().map_err(core_error)?;
        }
        Ok(())
    }
    pub(super) fn preflight(&self, _state: &mut SessionState) -> Result<(), BrowserError> {
        self.current()?;

        if let Some(observation) = &self.tally {
            // New command evidence replaces only the advisory background view.
            // Existing allocations and live signing intents keep their original
            // captured observations; cloning this one never renews its lifetime.
            _state
                .member
                .observe_tally_chain(observation.view().map_err(core_error)?.clone())
                .map_err(approve_spend_error)?;
        }

        if self.request.approval {
            #[cfg(debug_assertions)]
            if std::env::var_os("MDK_TALLY_TRACE").is_some() {
                eprintln!("Tally command peer preflight: begin");
            }
            let preflight = _state
                .member
                .tally_approval_preflight(&_state.evidence, self.request.review.review.payment()?);
            #[cfg(debug_assertions)]
            if std::env::var_os("MDK_TALLY_TRACE").is_some() {
                eprintln!(
                    "Tally command peer preflight: allowed={}",
                    preflight.is_ok()
                );
            }
            if matches!(
                preflight,
                Err(SpendError::SigningDataNotReady(
                    TallyProposalReadiness::Checking
                ))
            ) {
                _state.draft_approval_checking(&self.request.review.review.txid());
            }
            preflight.map_err(approve_spend_error)?;
        }
        // Native preflight may read the store. Its duration must not extend the
        // original chain bound, nor may the following marker write do so.
        self.current()
    }
    pub(super) fn commit(
        self,
        state: &mut SessionState,
        operation: [u8; 32],
        now: u64,
        _token: &ExecutionToken,
    ) -> Result<Mutation, BrowserError> {
        self.current()?;
        let evidence = state.evidence.clone();
        let review = self.request.review.review.payment()?;

        let consent_was_saved = self.request.approval
            && state
                .member
                .approval_saved_for_review(review)
                .map_err(core_error)?;
        let txid = if self.request.approval {
            state.execution_now = now;
            let wallet = state.require_wallet()?;
            state.require_synced_spend_view(_token)?;
            let expected_slot = state.context.identity.my_slot;
            match state.member.approve_with_wallet(
                &evidence,
                &self.chain,
                review,
                self.request.acknowledgement,
                now,
                |request| wallet.sign_reviewed_script(request, expected_slot),
            ) {
                Ok(receipt) => receipt.txid,
                Err(
                    roundtable::table::member::SpendError::Signing
                    | roundtable::table::member::SpendError::SigningRouteBlocked
                    | roundtable::table::member::SpendError::StaleChain,
                ) if state.member.policy().is_none()
                    && state
                        .member
                        .approval_saved_for_review(review)
                        .map_err(core_error)? =>
                {
                    review.txid()
                }
                Err(error) => return Err(approve_spend_error(error)),
            }
        } else {
            state
                .member
                .resume_motion_with_operation(
                    &evidence,
                    &self.chain,
                    review,
                    self.request.acknowledgement,
                    operation,
                    now,
                )
                .map_err(core_error)?;
            review.txid()
        };

        state.acquisition_generation = state.acquisition_generation.saturating_add(1);
        state.chain.merge_display(&self.chain);
        let receipt = Receipt {
            txid,
            deliver: true,
            approval: self.request.approval,
            refresh_pending: true,
        };

        if self.request.approval {
            state.capture_tally_storage(
                &crate::wallet::session::tally_storage::original_execution(
                    _token.clone(),
                    self.epoch.clone(),
                    self.deadline,
                ),
            );
            let guard = if !consent_was_saved {
                state
                    .member
                    .retain_pending_tally_approval(
                        review,
                        self.deadline,
                        crate::wallet::session::tally_storage::original_admission(
                            _token.clone(),
                            self.epoch.clone(),
                            self.deadline,
                        ),
                    )
                    .map_err(core_error)?
            } else {
                None
            };
            if state.member.storage_pending() {
                // Re-approving an already saved proposer can issue a raw queue
                // job too. Drain it while this original command token is alive.
                return Ok(Mutation::AwaitApproval(Pending {
                    request: self.request,
                    epoch: self.epoch,
                    deadline: self.deadline,
                    completion: guard.as_ref().map(|guard| Completion {
                        proof: guard.receipt(),
                        receipt,
                    }),
                    receipt,
                    _guard: guard,
                }));
            }
            if !state
                .member
                .approval_saved_for_review(review)
                .map_err(core_error)?
            {
                return Err(invalid("approval consent was not durably saved"));
            }
        }
        Ok(Mutation::Complete(receipt))
    }
}

#[derive(Clone)]
pub(super) struct Completion {
    proof: roundtable::table::member::TallyApprovalReceipt,
    receipt: Receipt,
}

impl Completion {
    pub(super) fn saved(&self) -> Option<Receipt> {
        self.proof.saved().then_some(self.receipt)
    }
}

pub(super) struct Pending {
    request: Arc<Request>,
    epoch: crate::wallet::electrum_transport::EvidenceEpoch,
    deadline: NativeDeadline,
    receipt: Receipt,
    _guard: Option<roundtable::table::member::TallyApprovalGuard>,
    pub(super) completion: Option<Completion>,
}

impl Pending {
    pub(super) fn completed(&self) -> Option<Receipt> {
        self.completion.as_ref().and_then(Completion::saved)
    }
}

impl Source {
    /// One bounded original-owner completion turn. This never replays the
    /// approval command, its invocation marker, or its preflight acquisition.
    pub(super) fn approval_step(&self, pending: Pending) -> Result<Mutation, BrowserError> {
        // This original job is already terminal. Reporting its exact durable
        // receipt needs no fresh permission and must not poll unrelated work.
        if let Some(receipt) = pending.completed() {
            return Ok(Mutation::Complete(receipt));
        }
        self.phase_current()?;
        check_preflight_current(&pending.epoch, pending.deadline)?;
        let Some(mut state) = try_guard(&self.state)? else {
            return Ok(Mutation::AwaitApproval(pending));
        };
        if !Arc::ptr_eq(&self.commands, &state.command_store) {
            return Err(stopped());
        }
        self.phase_current()?;
        check_preflight_current(&pending.epoch, pending.deadline)?;
        let _permit = self.token.begin()?;
        let done = state.poll_tally_worker(&self.state)?;
        state.revision = state.revision.saturating_add(1);
        if let Some(receipt) = pending.completed() {
            return Ok(Mutation::Complete(receipt));
        }
        if !done {
            return Ok(Mutation::AwaitApproval(pending));
        }
        if !state
            .member
            .approval_saved_for_review(pending.request.review.review.payment()?)
            .map_err(core_error)?
        {
            return Err(invalid("approval consent was not durably saved"));
        }
        Ok(Mutation::Complete(pending.receipt))
    }
}
