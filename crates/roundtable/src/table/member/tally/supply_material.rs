//! Original supply intent across a ciphertext observation. No read completion
//! generates, activates or publishes an offer; those remain separate live turns.
use super::*;
use crate::store::orderings::{
    journal_worker,
    nonce_domain_read::{DomainObservation, DomainRead, Reader},
    Ledger,
};
use std::{sync::Arc, task::Poll};

pub(super) enum Intent {
    Prepare(CreationFacts),
    Generate(tally_supply::Allocated),
}
impl Intent {
    fn trace(&self, preparing: &'static str, generating: &'static str) {
        match self {
            Self::Prepare(facts) => facts.view.trace_supply(preparing),
            Self::Generate(allocated) => allocated.trace_supply(generating),
        }
    }
}
pub(super) struct Queued {
    runtime: [u8; 32],
    attempt: [u8; 32],
    intent: Intent,
    lane: Option<journal_worker::Reservation>,
    marker: Arc<dyn nonce_marker::NonceMarker>,
}
pub(super) struct Ready {
    queued: Queued,
    observation: DomainObservation,
}
pub(super) struct Work {
    queued: Option<Queued>,
    flight: DomainRead,
}
impl Work {
    pub(super) fn ready(&mut self) -> bool {
        self.flight.ready()
    }
    pub(super) fn poll(
        &mut self,
        ledger: &Ledger,
        live: Option<&Live>,
    ) -> Poll<Result<Option<Ready>, LedgerError>> {
        if !self.flight.ready() {
            return Poll::Pending;
        }
        let Some(queued) = self.queued.take() else {
            return Poll::Ready(Err(LedgerError::ContextMismatch));
        };
        if !live.is_some_and(|live| queued.matches(live)) {
            return Poll::Ready(Ok(None));
        }
        self.flight.poll(ledger).map(|result| {
            result.map(|observation| {
                queued
                    .intent
                    .trace("prepare-read-receipt", "generate-read-receipt");
                Some(Ready {
                    queued,
                    observation,
                })
            })
        })
    }
}
impl Queued {
    pub(super) fn matches(&self, live: &Live) -> bool {
        live.owner.runtime() == self.runtime
            && live.owner.authority().is_current()
            && live.signing.is_none()
            && live
                .exchange
                .as_ref()
                .is_some_and(|exchange| exchange.attempt() == self.attempt)
    }
    fn current(&self, ledger: &Ledger, live: &Live, state: &State) -> Result<(), SpendError> {
        ledger.ensure_usable()?;
        if !self.matches(live) {
            return Err(SpendError::Signing);
        }
        // Also checks the original relay attempt/route authorities and deadline.
        // False describes carry eligibility; the pre-read turn already retired
        // old resources before admitting fresh supply, and the read pins revision.
        if !live
            .exchange
            .as_ref()
            .ok_or(SpendError::Signing)?
            .can_retain_supply(ledger)
            .map_err(exchange_error)?
            && ledger
                .tally_supply()?
                .windows
                .values()
                .any(|window| !window.retired)
        {
            return Err(SpendError::Signing);
        }
        state
            .view
            .as_ref()
            .ok_or(SpendError::StaleChain)?
            .creation(&state.policy)
            .map_err(|_| SpendError::StaleChain)?;
        if let Intent::Prepare(facts) = &self.intent {
            facts
                .view
                .creation(&state.policy)
                .map_err(|_| SpendError::StaleChain)?;
        }
        Ok(())
    }
    fn request(&self) -> Result<Vec<u8>, SpendError> {
        let mut request = b"supply-domain".to_vec();
        request.extend(self.attempt);
        match &self.intent {
            Intent::Prepare(facts) => {
                request.extend([0, facts.proposer, facts.count]);
                request.extend(facts.anchor.to_be_bytes());
                let tip = facts.view.tip().map_err(|_| SpendError::StaleChain)?;
                request.extend(tip.height.to_be_bytes());
                request.extend(tip.hash.to_byte_array());
            }
            Intent::Generate(allocated) => {
                request.push(1);
                request.extend(allocated.read_binding().map_err(supply_error)?);
            }
        }
        Ok(request)
    }
}

#[cfg(test)]
type TestReaderBinding = ([u8; 32], u8, bool, Reader);

#[cfg(test)]
std::thread_local! {
    static READER: std::cell::RefCell<Option<TestReaderBinding>> = const { std::cell::RefCell::new(None) };
}
impl Member {
    /// Resume the saved allocation before unrelated inbox or relay work can
    /// consume its original chain lifetime. This is a live turn, not receipt
    /// adoption: the original allocation, attempt, owner and read gates apply.
    pub(super) fn tally_resume_allocation(&mut self, state: &mut State) -> Result<(), SpendError> {
        let live = state.live.as_ref().ok_or(SpendError::Signing)?;
        let (attempt, allocated) = live.allocated.as_deref().ok_or(SpendError::Signing)?;
        if live.signing.is_some()
            || live
                .exchange
                .as_ref()
                .is_none_or(|exchange| exchange.attempt() != *attempt)
            || !live.owner.accepts_allocation(&self.ledger, allocated)
        {
            return Err(SpendError::Signing);
        }
        #[cfg(test)]
        let reserved = state.next_generation_lane.take();
        #[cfg(not(test))]
        let reserved = None;
        let Some(lane) = checkpoint_lane(reserved)? else {
            return Ok(());
        };
        let marker = nonce_marker::installed().ok_or(SpendError::Signing)?;
        let (_, allocated) = *state
            .live
            .as_mut()
            .ok_or(SpendError::Signing)?
            .allocated
            .take()
            .ok_or(SpendError::Signing)?;
        self.tally_queue_supply_read(state, Intent::Generate(allocated), lane, marker)
    }

    pub(super) fn tally_queue_supply_read(
        &mut self,
        state: &mut State,
        intent: Intent,
        lane: journal_worker::Reservation,
        marker: Arc<dyn nonce_marker::NonceMarker>,
    ) -> Result<(), SpendError> {
        let live = state.live.as_mut().ok_or(SpendError::Signing)?;
        if live.supply_wait.is_some() || live.supply_ready.is_some() || state.completion.is_some() {
            return Err(LedgerError::Pending.into());
        }
        live.supply_wait = Some(Box::new(Queued {
            runtime: live.owner.runtime(),
            attempt: live.exchange.as_ref().ok_or(SpendError::Signing)?.attempt(),
            intent,
            lane: Some(lane),
            marker,
        }));
        self.tally_supply_read_turn(state)
    }
    pub(super) fn tally_supply_read_turn(&mut self, state: &mut State) -> Result<(), SpendError> {
        if state.completion.is_some() {
            return Err(LedgerError::Pending.into());
        }
        let live = state.live.as_ref().ok_or(SpendError::Signing)?;
        if let Some(ready) = &live.supply_ready {
            ready.queued.current(&self.ledger, live, state)?;
            // A foreground command may have changed the journal after read
            // adoption. End this speculative refill before custody or mutation;
            // never re-read or renew its intent. The driver may continue with
            // that command, while actual storage failures still propagate.
            if let Err(error) = ready.observation.current(&self.ledger) {
                if error == LedgerError::StaleProposal {
                    let live = state.live.as_mut().ok_or(SpendError::Signing)?;
                    live.discard_supply();
                    // Keep the original wallet owner, chain view and unrelated
                    // approval work. Only this speculative refill is obsolete.
                    return Ok(());
                }
                return Err(error.into());
            }
        }
        if let Some(queued) = &live.supply_wait {
            queued.current(&self.ledger, live, state)?;
        }
        let live = state.live.as_mut().ok_or(SpendError::Signing)?;
        if let Some(ready) = live.supply_ready.take() {
            return self.tally_consume_supply_read(state, *ready);
        }
        let mut queued = live.supply_wait.take().ok_or(SpendError::Signing)?;
        if queued.lane.is_none() {
            #[cfg(test)]
            let reserved = state.next_allocation_lane.take();
            #[cfg(not(test))]
            let reserved = None;
            let Some(lane) = checkpoint_lane(reserved)? else {
                live.supply_wait = Some(queued);
                return Ok(());
            };
            queued.lane = Some(lane);
        }
        #[cfg(test)]
        let injected = READER.with_borrow_mut(|slot| {
            if slot.as_ref().is_some_and(|(wallet, seat, generate, _)| {
                *wallet == self.identity.wallet_id
                    && *seat == self.identity.my_slot
                    && *generate == matches!(queued.intent, Intent::Generate(_))
            }) {
                slot.take().map(|(_, _, _, reader)| reader)
            } else {
                None
            }
        });
        #[cfg(not(test))]
        let injected = None;
        let reader = match injected.map_or_else(Reader::new, Ok) {
            Ok(reader) => reader,
            Err(LedgerError::Capacity) => {
                live.supply_wait = Some(queued);
                return Ok(());
            }
            Err(cause) => return Err(cause.into()),
        };
        queued
            .intent
            .trace("prepare-read-dispatch", "generate-read-dispatch");
        let flight =
            self.tally_read_domain(&state.policy, &live.owner, &queued.request()?, reader)?;
        state.completion = Some(signing::Completion::SupplyRead(Box::new(Work {
            queued: Some(*queued),
            flight,
        })));
        Ok(())
    }
    fn tally_consume_supply_read(
        &mut self,
        state: &mut State,
        ready: Ready,
    ) -> Result<(), SpendError> {
        let Ready {
            mut queued,
            observation,
        } = ready;
        queued
            .intent
            .trace("prepare-read-consume", "generate-read-consume");
        let lane = queued.lane.take().ok_or(SpendError::Signing)?;
        let musig = self.musig2_policy().cloned();
        let frost = self.frost_policy().cloned();
        let source = match self.fixed_scheme()? {
            Scheme::Musig2 => Preprocessor::musig2(
                musig.as_ref().ok_or(SpendError::NotFormed)?,
                self.identity.my_slot,
                &self.seal.secret,
                self.account.wallet_signer(),
            ),
            Scheme::Frost => {
                {
                    Preprocessor::frost(
                        frost.as_ref().ok_or(SpendError::NotFormed)?,
                        self.identity.my_slot,
                        &self.seal.secret,
                        self.frost_share.as_deref().ok_or(SpendError::Signing)?,
                    )
                }
            }
        };
        let supplier = Supplier {
            policy: &state.policy,
            owner: self.identity.my_slot,
            seal: &self.seal.secret,
            preprocessor: &source,
        };
        let owner = &state.live.as_ref().ok_or(SpendError::Signing)?.owner;
        match queued.intent {
            Intent::Prepare(facts) => match owner
                .prepare_observed_supply(
                    &mut self.ledger,
                    queued.marker.as_ref(),
                    &supplier,
                    &facts,
                    observation,
                    &mut self.runtime,
                )
                .map_err(supply_error)?
            {
                tally_supply::PreparedSupply::Domain(write) => {
                    queued.intent = Intent::Prepare(facts);
                    state.completion = Some(signing::Completion::SupplyDomain {
                        flight: write.dispatch(lane),
                        queued: Some(Box::new(queued)),
                    });
                }
                tally_supply::PreparedSupply::Allocation(Step::Ready(allocation)) => {
                    state.completion = Some(signing::Completion::Allocation {
                        attempt: queued.attempt,
                        flight: Box::new(
                            allocation
                                .dispatch(&self.ledger, lane)
                                .map_err(supply_error)?,
                        ),
                        marker: queued.marker,
                    });
                }
                tally_supply::PreparedSupply::Allocation(Step::Maintenance(work)) => {
                    start_maintenance(work, &mut self.ledger, &queued.marker, state, Some(lane))?
                }
            },
            Intent::Generate(allocated) => {
                let generation = owner
                    .finish_observed_creation(&mut self.ledger, &supplier, allocated, observation)
                    .map_err(supply_error)?;
                state.completion = Some(signing::Completion::Generation {
                    attempt: queued.attempt,
                    flight: generation.dispatch(lane),
                });
            }
        }
        Ok(())
    }
    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_supply_reader(
        &self,
        generate: bool,
        reader: Reader,
    ) {
        READER.with_borrow_mut(|slot| {
            assert!(slot.is_none());
            *slot = Some((
                self.identity.wallet_id,
                self.identity.my_slot,
                generate,
                reader,
            ));
        });
    }
    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_supply_waiting(&self) -> bool {
        self.tally
            .as_ref()
            .and_then(|state| state.live.as_ref())
            .is_some_and(|live| live.supply_wait.is_some())
    }
}
