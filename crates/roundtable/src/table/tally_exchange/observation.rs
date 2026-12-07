//! One received original and its exact durable completion. A late receipt
//! preserves evidence but cannot complete a lost or expired relay request.
use super::*;
use crate::{
    socket::hub::MemoryCredit,
    store::orderings::{journal_worker, CheckpointFlight},
};
use crate::elapsed::Deadline as NativeDeadline;
use std::{
    sync::atomic::{AtomicBool, Ordering},
    task::Poll,
};

pub(crate) enum Turn {
    Progress(Progress),
    Observation(ObservationFlight),
    Peer(PeerJob),
}

pub(super) struct Observation {
    route: usize,
    request: SubscriptionId,
    phase: Phase,
    original: Original,
    completed: Arc<AtomicBool>,
    credit: Option<MemoryCredit>,
}
impl Drop for Observation {
    fn drop(&mut self) {
        if let Some(credit) = self.credit.take() {
            credit.retire_incomplete();
        }
    }
}

pub(super) enum PreparedObservation {
    Journal {
        observation: Observation,
        write: CheckpointWrite,
        lane: journal_worker::Reservation,
    },
    Peer {
        observation: Observation,
        job: PeerJob,
    },
}
impl PreparedObservation {
    pub(super) fn dispatch(self, credit: Option<MemoryCredit>) -> (Observation, Turn) {
        match self {
            Self::Journal {
                mut observation,
                write,
                lane,
            } => {
                observation.credit = credit;
                let completed = observation.completed.clone();
                (
                    observation,
                    Turn::Observation(ObservationFlight {
                        flight: write.dispatch(lane),
                        completed,
                    }),
                )
            }
            Self::Peer {
                mut observation,
                job,
            } => {
                observation.credit = credit;
                (observation, Turn::Peer(job))
            }
        }
    }
}

/// One bounded authenticated peer event awaiting original-owner storage work.
/// Its native outcome and pre-invocation readbacks survive worker return loss.
pub(crate) struct PeerJob {
    policy: Policy,
    stream: StreamKey,
    reader: u8,
    owner: u8,
    seal: Vec<u8>,
    expires: NativeDeadline,
    writer: Authority,
    flight: Authority,
    completed: Arc<AtomicBool>,
    retained: Option<crate::store::TallyIntakeReceipts>,
    result: Option<Result<(), LedgerError>>,
}
impl PeerJob {
    pub(crate) fn deadline(&self) -> Option<NativeDeadline> {
        self.result.is_none().then_some(self.expires)
    }
    pub(crate) fn retain(
        &mut self,
        execution: &crate::store::TallyIntakeExecution,
    ) -> Result<(), LedgerError> {
        if self.result.is_some() || self.retained.is_some() {
            return Err(LedgerError::ContextMismatch);
        }
        self.retained = Some(execution.receipts());
        Ok(())
    }
    pub(crate) fn refuse(&mut self, error: LedgerError) {
        if self.result.is_none() {
            if let Some(receipts) = &self.retained {
                receipts.stop();
            }
            self.result = Some(Err(error));
        }
    }
    pub(crate) fn receipts(&self) -> Option<crate::store::TallyIntakeReceipts> {
        self.retained.clone()
    }
    pub(crate) fn run(
        &mut self,
        ledger: &mut Ledger,
        mut execution: crate::store::TallyIntakeExecution,
        admission: &dyn crate::store::TallyStorageAdmission,
    ) {
        if self.result.is_some() {
            return;
        }
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if self
                .retained
                .as_ref()
                .is_none_or(|retained| !retained.same_execution(&execution.receipts()))
            {
                return Err(LedgerError::ContextMismatch);
            }
            if !self.writer.is_current()
                || !self.flight.is_current()
                || self.expires.remaining().is_err()
            {
                return Err(LedgerError::StaleProposal);
            }
            let mut intake = None;
            admission.invoke(&mut || {
                intake = Some(ledger.prepare_tally_peer_checkpoint(
                    &self.policy,
                    &self.stream,
                    self.reader,
                    self.owner,
                    &self.seal,
                ));
            })?;
            execution.run(
                intake.ok_or(LedgerError::ContextMismatch)??,
                ledger,
                admission,
            )?;
            Ok(())
        }));
        match result {
            Ok(result) => {
                if result.is_ok() {
                    self.completed.store(true, Ordering::Release);
                }
                self.result = Some(result);
            }
            Err(panic) => {
                ledger.require_reopen();
                self.result = Some(Err(LedgerError::ReopenRequired));
                std::panic::resume_unwind(panic);
            }
        }
    }
    pub(crate) fn poll(&self) -> Poll<Result<(), LedgerError>> {
        self.result.map_or(Poll::Pending, Poll::Ready)
    }
}

/// The original Member keeps this even after the exchange is disconnected.
/// Only adoption on the original Ledger can make the exact observation ready.
pub(crate) struct ObservationFlight {
    flight: CheckpointFlight,
    completed: Arc<AtomicBool>,
}
impl ObservationFlight {
    pub(crate) fn ready(&mut self) -> bool {
        self.flight.ready()
    }
    pub(crate) fn poll(&mut self, ledger: &mut Ledger) -> Poll<Result<(), LedgerError>> {
        let result = match self.flight.poll_complete(ledger) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(result) => result,
        };
        if result.is_ok() {
            self.completed.store(true, Ordering::Release);
        }
        Poll::Ready(result.map(|_| ()))
    }
}

impl<L: RelayLink> Exchange<L> {
    /// Resume a completed supply observation before unrelated courier work.
    /// This is scheduling metadata only; allocation/activation still need the
    /// ordinary supply turn and its current Bitcoin observation.
    pub(crate) fn supply_receipt_ready(&self) -> bool {
        self.config.mode == Mode::FreshSupply
            && matches!(self.phase, Phase::Recovery | Phase::Readback)
            && self.asynchronous()
            && self.current()
            && self
                .observation
                .as_ref()
                .is_some_and(|observation| observation.completed.load(Ordering::Acquire))
    }

    /// One completed original signing receipt can resume public observation
    /// work. This hint grants no binding or confirmation permission; the
    /// resumed read still checks its exact history, route, phase and receipt.
    pub(crate) fn signing_receipt_ready(&self) -> bool {
        matches!(self.config.mode, Mode::ExistingResources)
            && matches!(self.phase, Phase::Recovery | Phase::Readback)
            && self.asynchronous()
            && self.current()
            && self
                .observation
                .as_ref()
                .is_some_and(|observation| observation.completed.load(Ordering::Acquire))
    }

    /// Scheduling hint for one completed original peer receipt. A queued wire
    /// reply alone cannot take priority; resumption still checks `live` and the
    /// exact request, phase and receipt before accepting any observation.
    pub(crate) fn peer_receipt_ready(&self) -> bool {
        matches!(self.config.mode, Mode::PeerInventory { .. })
            && self.phase == Phase::Recovery
            && self.asynchronous()
            && self.current()
            && self
                .observation
                .as_ref()
                .is_some_and(|observation| observation.completed.load(Ordering::Acquire))
    }

    pub(super) fn prepare_observation(
        &self,
        route: usize,
        original: Original,
        ledger: &mut Ledger,
        lane: journal_worker::Reservation,
    ) -> Result<PreparedObservation, Error> {
        let request = self.routes[route].request.ok_or(Error::Incomplete)?;
        let write = ledger.prepare_checkpoint_write(&original, false)?;
        Ok(PreparedObservation::Journal {
            observation: Observation {
                route,
                request,
                phase: self.phase,
                original,
                completed: Arc::new(AtomicBool::new(false)),
                credit: None,
            },
            write,
            lane,
        })
    }

    pub(super) fn prepare_peer(
        &self,
        route: usize,
        reader: u8,
        original: Original,
    ) -> Result<PreparedObservation, Error> {
        let completed = Arc::new(AtomicBool::new(false));
        let job = PeerJob {
            policy: self.config.policy.clone(),
            stream: self.config.stream.clone(),
            reader,
            owner: self.config.owner,
            seal: original.seal().to_vec(),
            expires: self.expires,
            writer: self.writer.authority.clone(),
            flight: self.flight.0.clone(),
            completed: completed.clone(),
            retained: None,
            result: None,
        };
        Ok(PreparedObservation::Peer {
            observation: Observation {
                route,
                request: self.routes[route].request.ok_or(Error::Incomplete)?,
                phase: self.phase,
                original,
                completed,
                credit: None,
            },
            job,
        })
    }

    pub(super) fn resume_observation(&mut self, ledger: &Ledger) -> Result<Option<usize>, Error> {
        self.live(ledger)?;
        let observation = self.observation.as_ref().ok_or(Error::Incomplete)?;
        if !observation.completed.load(Ordering::Acquire) {
            return Ok(None);
        }
        let mut observation = self.observation.take().ok_or(Error::Incomplete)?;
        let route = &mut self.routes[observation.route];
        if self.phase != observation.phase
            || route.request != Some(observation.request)
            || route.done
            || route.awaiting_auth
            || route.result.is_some()
            || route
                .evidence
                .as_ref()
                .is_none_or(|e| e.response(e.key()).is_err())
            || observation.credit.as_ref().is_some_and(|credit| {
                credit.page_state() == Some(crate::socket::hub::PageState::RetiredIncomplete)
            })
        {
            return Err(Error::Incomplete);
        }
        // Contradictions and mismatched readback originals were recorded before
        // this verdict. Completing storage never supplies readback authority.
        if self.phase == Phase::Readback
            && self
                .intended
                .as_ref()
                .is_none_or(|c| c.id() != observation.original.id())
        {
            return Err(Error::Incomplete);
        }
        route.result = Some(observation.original.checkpoint().clone());
        if let Some(credit) = observation.credit.take() {
            credit.committed();
        }
        Ok(Some(observation.route))
    }

    #[cfg(test)]
    pub(crate) fn step(
        &mut self,
        ledger: &mut Ledger,
        signer: &(impl StreamSigner + ?Sized),
        now: u64,
        entropy: &mut impl Entropy,
    ) -> Result<Progress, Error> {
        loop {
            match self.step_owned(ledger, signer, now, entropy)? {
                Turn::Progress(progress) => return Ok(progress),
                Turn::Peer(mut job) => {
                    let scope = crate::runtime::identity::Scope::new(
                        crate::Network::Regtest,
                        self.config.policy.wallet,
                        self.config.policy.roster[job.reader as usize].1,
                        ledger.history_identity(),
                    )
                    .unwrap();
                    let execution =
                        crate::store::TallyIntakeExecution::test_new(scope, job.expires, 2);
                    job.retain(&execution).unwrap();
                    job.run(
                        ledger,
                        execution,
                        &crate::store::TallyIntakeExecution::test_admission(),
                    );
                    let Poll::Ready(result) = job.poll() else {
                        panic!("fixture worker finished");
                    };
                    self.poison(result.map_err(Error::Storage))?;
                }
                Turn::Observation(mut flight) => {
                    let until = Instant::now() + Duration::from_secs(5);
                    loop {
                        match flight.poll(ledger) {
                            Poll::Ready(result) => {
                                self.poison(result.map_err(Error::Storage))?;
                                break;
                            }
                            Poll::Pending => {
                                assert!(crate::clock::Instant::now() < until);
                                std::thread::sleep(Duration::from_millis(1));
                            }
                        }
                    }
                    // Resume at the next route of this original bounded turn.
                    // No response is parsed or charged for a second time.
                }
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn test_observation_lane(&mut self, lane: journal_worker::Reservation) {
        self.next_observation_lane = Some(lane);
    }
}
