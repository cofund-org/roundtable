//! Owned public intake stages shared by peer discovery and ordinary rewraps.
//! A second candidate is prepared only after the preceding exact native fact.
use super::*;
use crate::{
    crypto::stream::StreamKey,
    motion::{tally_inventory::Head, tally_policy::Policy},
};
use roundtable_core::{
    runtime::{
        identity::{OperationKey, OwnerGeneration, Phase, ProjectionKey},
        projections,
        time::{Deadline, Moment},
    },
    store::{
        tally_evidence::Intake,
        tally_projection::{Fact, Plan},
    },
};
use std::task::Poll;

enum Route {
    Done,
    Session {
        owner: u8,
        seal: Vec<u8>,
        inventory: Option<(u8, Head)>,
    },
    Head {
        owner: u8,
        proposer: u8,
        head: Head,
    },
    Offer {
        proposer: u8,
        body: Vec<u8>,
    },
}

/// Owned authenticated intake work. Preparing a stage performs storage reads;
/// the host must do that on its original storage worker, under live admission.
/// This object is not a writer lease, private authority or a replay permit.
#[must_use = "retain or explicitly discard uninvoked intake"]
pub struct TallyIntake {
    context: Option<(Policy, StreamKey)>,
    opening: Option<Arc<Barriers>>,
    binding: Option<(OperationKey, Phase, Deadline)>,
    route: Route,
    outcome: TallyIntakeOutcome,
}

/// Facts from the completed stages, retained independently of any later failure.
/// Full > Conflict > Added > Duplicate is the existing advisory outcome order.
#[derive(Debug)]
pub struct TallyIntakeOutcome {
    result: Intake,
    receipts: Vec<Fact>,
}
impl TallyIntakeOutcome {
    /// Combined advisory result; never a signature or permission count.
    pub fn result(&self) -> Intake {
        self.result
    }
    /// At most two positive native projection facts, in actual commit order.
    pub fn receipts(&self) -> &[Fact] {
        &self.receipts
    }
}

/// A preparation/binding refusal preserves earlier committed facts. The failed
/// uninvoked stage is discarded; this value cannot retry or authorize work.
#[derive(Debug)]
pub struct TallyIntakeFailure {
    error: LedgerError,
    outcome: TallyIntakeOutcome,
}
impl TallyIntakeFailure {
    /// Native refusal, without inferring whether an earlier stage committed.
    pub fn error(&self) -> LedgerError {
        self.error
    }
    /// Earlier positive facts remain available independently of this failure.
    pub fn outcome(&self) -> &TallyIntakeOutcome {
        &self.outcome
    }
    /// Consume the failure while retaining its public accounting record.
    pub fn into_parts(self) -> (LedgerError, TallyIntakeOutcome) {
        (self.error, self.outcome)
    }
}

/// One bounded native preparation step; there is no second prepared candidate.
pub enum TallyIntakeStep {
    /// All required stages are accounted, or this was a validated no-op.
    Complete(TallyIntakeOutcome),
    /// Exactly one original-opening candidate awaits invocation.
    Prepared(TallyIntakePrepared),
}
enum Candidate {
    Session(SessionWrite),
    Inventory(InventoryWrite),
}
impl Candidate {
    fn plan(&self, ledger: &Ledger) -> Result<Plan, LedgerError> {
        match self {
            Self::Session(w) => w.plan(ledger),
            Self::Inventory(w) => w.plan(ledger),
        }
    }
    #[cfg(test)]
    fn complete(self, ledger: &mut Ledger) -> Result<Fact, LedgerError> {
        match self {
            Self::Session(w) => ledger.complete_session_checkpoint_fact(w),
            Self::Inventory(w) => ledger.complete_peer_inventory_fact(w),
        }
    }
    fn bind(
        self,
        ledger: &Ledger,
        key: ProjectionKey,
        deadline: Deadline,
    ) -> Result<(ProjectionTask, ProjectionFlight), LedgerError> {
        match self {
            Self::Session(w) => w.bind(ledger, key, deadline),
            Self::Inventory(w) => w.bind(ledger, key, deadline),
        }
    }
}

/// Move-only prepared stage and its unprepared continuation.
#[must_use = "retain the original prepared stage and its prior receipts"]
pub struct TallyIntakePrepared {
    candidate: Candidate,
    plan: Plan,
    next: TallyIntake,
}
impl TallyIntakePrepared {
    /// Bind this exact stage before invocation. The host reserves worker and
    /// completion capacity first and retains both flight and continuation.
    pub fn bind(
        mut self,
        ledger: &Ledger,
        operation: OperationKey,
        phase: Phase,
        deadline: Deadline,
    ) -> Result<(ProjectionTask, ProjectionFlight, TallyIntakeContinuation), TallyIntakeFailure>
    {
        if self
            .next
            .binding
            .is_some_and(|bound| bound != (operation, phase, deadline))
        {
            return Err(TallyIntakeFailure {
                error: LedgerError::ContextMismatch,
                outcome: self.next.outcome,
            });
        }
        if !matches!(self.next.route, Route::Done) {
            let next_phase = match phase.next() {
                Ok(next) => next,
                Err(_) => {
                    return Err(TallyIntakeFailure {
                        error: LedgerError::Capacity,
                        outcome: self.next.outcome,
                    })
                }
            };
            self.next.binding = Some((operation, next_phase, deadline));
        }
        let key = ProjectionKey::new(operation, phase, self.plan);
        let (task, flight) = match self.candidate.bind(ledger, key, deadline) {
            Ok(bound) => bound,
            Err(error) => {
                return Err(TallyIntakeFailure {
                    error,
                    outcome: self.next.outcome,
                })
            }
        };
        Ok((
            task,
            flight,
            TallyIntakeContinuation {
                key,
                next: self.next,
            },
        ))
    }
    /// Exact public row plan; accessing this owned value performs no I/O.
    pub fn plan(&self) -> Plan {
        self.plan
    }
}

/// Original operation/phase-bound continuation, holding preceding receipts.
#[must_use = "retain alongside the original flight until its outcome is accounted"]
pub struct TallyIntakeContinuation {
    key: ProjectionKey,
    next: TallyIntake,
}
/// Accounting after one stage; only Continue permits preparing the next stage.
#[expect(
    clippy::large_enum_variant,
    reason = "Return the original continuation or its accumulated receipts without allocating during result adoption."
)]
pub enum TallyIntakeAdvance {
    /// Original lifetime remains eligible; the next candidate is still unprepared.
    Continue(TallyIntake),
    /// Keep completed public facts, but discard every uninvoked dependent stage.
    Stopped(TallyIntakeOutcome),
}
impl TallyIntakeContinuation {
    /// Passive diagnostic of this exact stage's positive native completion.
    /// This neither consumes the continuation nor checks/grants its lifetime.
    /// A failed, uncertain, unrelated or reconciled flight is not a receipt.
    #[cfg(any(test, any(test, feature = "test-support"), debug_assertions))]
    pub(crate) fn completion_observation(
        &self,
        flight: &ProjectionFlight,
    ) -> Option<TallyIntakeOutcome> {
        let Poll::Ready(completed) = flight.poll() else {
            return None;
        };
        if completed.key != self.key
            || !matches!(
                completed.state,
                projections::State::Committed | projections::State::Unchanged
            )
        {
            return None;
        }
        let Some(ProjectionOutcome::Fact(fact)) = completed.outcome else {
            return None;
        };
        if fact.plan() != self.key.plan()
            || fact.validate().is_err()
            || self.next.outcome.receipts.len() >= 2
        {
            return None;
        }
        let mut receipts = self.next.outcome.receipts.clone();
        receipts.push(fact);
        Some(TallyIntakeOutcome {
            result: self.next.outcome.result.combine(fact.plan().outcome()),
            receipts,
        })
    }

    #[cfg(test)]
    /// Positive earlier stages survive a pending, failed or mismatched reply.
    pub fn prior_receipts(&self) -> &[Fact] {
        self.next.outcome.receipts()
    }
    /// Reject unrelated operation/phase, uncertain/failed native results and
    /// reconciliation. Errors return this intact continuation, never replay it.
    #[expect(
        clippy::result_large_err,
        reason = "Return the intact continuation on pending or failed adoption without a new allocation on the error path."
    )]
    pub fn resume(
        mut self,
        flight: &ProjectionFlight,
        owner: OwnerGeneration,
        now: Moment,
    ) -> Result<TallyIntakeAdvance, (LedgerError, Self)> {
        let completed = match flight.poll() {
            Poll::Pending => return Err((LedgerError::Pending, self)),
            Poll::Ready(completed) => completed,
        };
        if completed.key != self.key {
            return Err((LedgerError::ContextMismatch, self));
        }
        let fact = match completed.outcome {
            Some(ProjectionOutcome::Fact(fact))
                if matches!(
                    completed.state,
                    projections::State::Committed | projections::State::Unchanged
                ) =>
            {
                fact
            }
            Some(
                ProjectionOutcome::NotInvoked(e)
                | ProjectionOutcome::Aborted(e)
                | ProjectionOutcome::Indeterminate(e),
            ) => return Err((e, self)),
            _ if completed.state == projections::State::NotStarted => {
                return Ok(TallyIntakeAdvance::Stopped(self.next.outcome))
            }
            _ => return Err((LedgerError::ReopenRequired, self)),
        };
        if let Err(e) = self.next.record(self.key.plan(), fact) {
            return Err((e, self));
        }
        if flight.can_continue(owner, now) {
            Ok(TallyIntakeAdvance::Continue(self.next))
        } else {
            Ok(TallyIntakeAdvance::Stopped(self.next.outcome))
        }
    }
}

impl TallyIntake {
    pub(super) fn completed(result: Intake) -> Self {
        Self {
            context: None,
            opening: None,
            binding: None,
            route: Route::Done,
            outcome: TallyIntakeOutcome {
                result,
                receipts: Vec::new(),
            },
        }
    }
    fn with(ledger: &Ledger, policy: &Policy, stream: &StreamKey, route: Route) -> Self {
        Self {
            context: Some((policy.clone(), stream.clone())),
            opening: Some(ledger.barriers.clone()),
            binding: None,
            route,
            outcome: TallyIntakeOutcome {
                result: Intake::Duplicate,
                receipts: Vec::with_capacity(2),
            },
        }
    }
    pub(super) fn session(
        ledger: &Ledger,
        policy: &Policy,
        stream: &StreamKey,
        owner: u8,
        seal: &[u8],
    ) -> Result<Self, LedgerError> {
        if seal.len() > crate::socket::event::MAX_EVENT_BYTES {
            return Err(LedgerError::ContextMismatch);
        }
        Ok(Self::with(
            ledger,
            policy,
            stream,
            Route::Session {
                owner,
                seal: seal.to_vec(),
                inventory: None,
            },
        ))
    }
    pub(super) fn peer(
        ledger: &Ledger,
        policy: &Policy,
        stream: &StreamKey,
        proposer: u8,
        owner: u8,
        head: Head,
        session: bool,
    ) -> Self {
        let route = if session {
            Route::Session {
                owner,
                seal: head.seal().to_vec(),
                inventory: Some((proposer, head)),
            }
        } else {
            Route::Head {
                owner,
                proposer,
                head,
            }
        };
        Self::with(ledger, policy, stream, route)
    }
    pub(super) fn offer(
        ledger: &Ledger,
        policy: &Policy,
        stream: &StreamKey,
        proposer: u8,
        body: &[u8],
    ) -> Result<Self, LedgerError> {
        if body.len() > crate::motion::tally_nonce::MAX_OFFER_BYTES {
            return Err(LedgerError::ContextMismatch);
        }
        Ok(Self::with(
            ledger,
            policy,
            stream,
            Route::Offer {
                proposer,
                body: body.to_vec(),
            },
        ))
    }
    /// Consume one raw stage and prepare against the original Ledger. Refusal
    /// discards uninvoked work but retains every earlier positive receipt.
    pub fn prepare(mut self, ledger: &Ledger) -> Result<TallyIntakeStep, TallyIntakeFailure> {
        let route = std::mem::replace(&mut self.route, Route::Done);
        if matches!(route, Route::Done) {
            return Ok(TallyIntakeStep::Complete(self.outcome));
        }
        let prepared = (|| {
            if !self
                .opening
                .as_ref()
                .is_some_and(|opening| Arc::ptr_eq(opening, &ledger.barriers))
            {
                #[cfg(test)]
                TallyIntakeExecution::test_trace_refusal("ledger_opening_changed");
                return Err(LedgerError::StaleProposal);
            }
            let (policy, stream) = self.context.as_ref().ok_or(LedgerError::ContextMismatch)?;
            let candidate = match route {
                Route::Session {
                    owner,
                    seal,
                    inventory,
                } => {
                    let write = ledger.prepare_session_checkpoint(policy, stream, owner, &seal)?;
                    if let Some((proposer, head)) = inventory {
                        self.route = Route::Head {
                            owner,
                            proposer,
                            head,
                        };
                    }
                    Candidate::Session(write)
                }
                Route::Head {
                    owner,
                    proposer,
                    head,
                } => Candidate::Inventory(
                    ledger.prepare_inventory_head(policy, stream, proposer, owner, head)?,
                ),
                Route::Offer { proposer, body } => Candidate::Inventory(
                    ledger.prepare_inventory_offer(policy, stream, proposer, &body)?,
                ),
                Route::Done => unreachable!(),
            };
            let plan = candidate.plan(ledger)?;
            Ok((candidate, plan))
        })();
        match prepared {
            Ok((candidate, plan)) => Ok(TallyIntakeStep::Prepared(TallyIntakePrepared {
                candidate,
                plan,
                next: self,
            })),
            Err(error) => Err(TallyIntakeFailure {
                error,
                outcome: self.outcome,
            }),
        }
    }
    fn record(&mut self, expected: Plan, fact: Fact) -> Result<(), LedgerError> {
        if fact.plan() != expected || fact.validate().is_err() || self.outcome.receipts.len() >= 2 {
            return Err(LedgerError::ContextMismatch);
        }
        self.outcome.result = self.outcome.result.combine(fact.plan().outcome());
        self.outcome.receipts.push(fact);
        Ok(())
    }
    /// Serialized fixture driver only; live consumers always dispatch owned work.
    #[cfg(test)]
    pub(super) fn complete(mut self, ledger: &mut Ledger) -> Result<Intake, LedgerError> {
        loop {
            match self.prepare(ledger).map_err(|failure| failure.error)? {
                TallyIntakeStep::Complete(outcome) => return Ok(outcome.result),
                TallyIntakeStep::Prepared(prepared) => {
                    let fact = prepared.candidate.complete(ledger)?;
                    self = prepared.next;
                    self.record(prepared.plan, fact)?;
                }
            }
        }
    }
}
