//! The exact built candidate crosses marker, SQL and retained-review completion
//! on one reserved worker. Polling never invokes or reconstructs the payment.
use super::*;
use crate::wallet::{
    network_runtime::{ExecutionPermit, ExecutionToken},
    wallet_store,
};
use roundtable::elapsed::Deadline as NativeDeadline;
use roundtable::runtime::{identity::Scope, NativeClock};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    task::Poll,
};

/// Reserved under the original session and freshness locks. Local scan-result,
/// candidate and restored-review workers retain their original result through
/// delivery. No network read holds this lane; dropping a controller cannot
/// release an invoked worker's duty.
#[derive(Clone, Default)]
pub(super) struct Lane(Arc<AtomicBool>);
pub(super) struct CommitLease(Arc<AtomicBool>);
impl Lane {
    pub(super) fn pending(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
    fn owns(&self, lease: &CommitLease) -> bool {
        Arc::ptr_eq(&self.0, &lease.0) && self.pending()
    }
    pub(super) fn reserve(&self) -> Result<Arc<CommitLease>, BrowserError> {
        self.0
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| BrowserError::Execution {
                status: crate::wallet::BrowserExecutionStatus::Deferred,
                details: "the original preparation completion is pending".into(),
            })?;
        Ok(Arc::new(CommitLease(self.0.clone())))
    }
}
impl Drop for CommitLease {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

mod build;
pub(super) use build::{Job, Request};

#[derive(Clone)]
pub(super) enum Kind {
    Payment {
        reserved: Vec<OutPoint>,
    },
    Replacement {
        parent: Txid,
        inputs: Vec<OutPoint>,
        authority: [u8; 32],
    },
}
impl Kind {
    fn check_chain(&self, chain: &ObservedChain) -> Result<(), BrowserError> {
        if let Self::Replacement { parent, inputs, .. } = self {
            roundtable::table::member::check_replacement_inputs(chain, parent, inputs)
                .map_err(|error| prepare_spend_error(PrepareStage::ReviewPayment, error))?;
        }
        Ok(())
    }
}
struct Source {
    // The extra wallet/store handles close before the state-owned Member.
    wallet: Arc<BrowserWallet>,
    log: developer_log::DeveloperLogContext,

    commands: Arc<Mutex<command_store::Opening>>,
    state: Arc<Mutex<SessionState>>,
    freshness: Arc<Mutex<BrowserTableWalletFreshness>>,
    token: ExecutionToken,
    deadline: NativeDeadline,
    route: u64,
    scope: Scope,
    revision: u64,
    acquisition: u64,
    ticket: u64,
    evidence: LocalWalletView,
    chain: ObservedChain,
    // A bound candidate is read and committed under one local lease. The test
    // compatibility entry reserves its completion separately, after binding.
    binding_lease: Option<Arc<CommitLease>>,
    clock: Arc<Mutex<NativeClock>>,
    clock_deadline: roundtable::runtime::time::Deadline,
}
struct Written {
    _invoked: ExecutionPermit,
    evidence: LocalWalletView,
    revision: u64,
}
struct Completed {
    review: Arc<BrowserTableReview>,
    revision: u64,
}
enum Phase {
    Writing(wallet_store::CompletionTask<Completed>),
    Publishing(Completed),
    Done,
}
/// Completion of the already-built candidate. The outer preparation retains
/// this move-only job; dropping it cannot stop invoked durable work.
struct CommitJob {
    lease: Option<Arc<CommitLease>>,
    phase: Phase,
    source: Arc<Source>,
}
fn preparation_log(
    session: &BrowserTableSession,
    command: Option<command_outcomes::RecordedCommand>,
) -> developer_log::DeveloperLogContext {
    let log = session.developer_log();
    match command {
        Some(command) => log.with_operation(&BrowserTableOperationContext {
            operation_id: command.id().into(),
            parent_operation_id: None,
            root_operation_id: Some(command.id().into()),
            trigger: "user.prepare".into(),
        }),
        None => log,
    }
}
fn stale() -> BrowserError {
    BrowserError::Execution {
        status: crate::wallet::BrowserExecutionStatus::NeedsReconcile,
        details: "Bitcoin evidence was invalidated before command invocation".into(),
    }
}
fn try_guard<T>(value: &Mutex<T>) -> Result<Option<std::sync::MutexGuard<'_, T>>, BrowserError> {
    match value.try_lock() {
        Ok(value) => Ok(Some(value)),
        Err(std::sync::TryLockError::WouldBlock) => Ok(None),
        Err(_) => Err(BrowserError::internal("preparation owner is unavailable")),
    }
}
impl Source {
    fn current(&self) -> Result<(), BrowserError> {
        self.token.check()?;
        if self.deadline.remaining().is_err() {
            return Err(BrowserError::Execution {
                status: crate::wallet::BrowserExecutionStatus::Deadline,
                details: "preparation original deadline expired".into(),
            });
        }
        if self.route != crate::wallet::electrum_transport::network_epoch() {
            return Err(stale());
        }
        let now = self
            .clock
            .try_lock()
            .map_err(command_store::lock_error)?
            .sample()
            .map_err(|_| stale())?
            .monotonic;
        self.clock_deadline.check(now).map_err(|_| stale())?;
        Ok(())
    }
    fn changed(&self, boundary: &'static str, reason: &'static str) -> BrowserError {
        // Closed labels only: no PSBT, key, request payload, filesystem path or error prose.
        bitcoin_event(
            &self.log,
            "payment.preparation_boundary",
            "failed",
            None,
            "The original preparation evidence changed",
            || {
                serde_json::json!({
                    "boundary": boundary, "reason": reason,
                })
            },
        );
        stale()
    }
    fn matches(
        &self,
        state: &SessionState,
        freshness: &BrowserTableWalletFreshness,
        revision: u64,
        boundary: &'static str,
    ) -> Result<(), BrowserError> {
        let changed = if self
            .binding_lease
            .as_ref()
            .is_some_and(|lease| !state.preparation_commit.owns(lease))
        {
            Some("preparation_owner")
        } else if state.revision != revision {
            Some("session_revision")
        } else if state.acquisition_generation != self.acquisition {
            Some("acquisition_generation")
        } else if state
            .member
            .runtime_scope()
            .map_err(|_| self.changed(boundary, "scope_unavailable"))?
            != self.scope
        {
            Some("runtime_scope")
        } else if !state
            .wallet
            .as_ref()
            .is_some_and(|wallet| Arc::ptr_eq(wallet, &self.wallet))
        {
            Some("wallet_owner")
        } else if !Arc::ptr_eq(&state.command_store, &self.commands) {
            Some("command_store_owner")
        } else if freshness.state != BrowserTableWalletSyncState::Complete {
            Some("freshness_incomplete")
        } else if freshness.revision != self.ticket {
            Some("freshness_revision")
        } else if freshness.execution_generation != Some(self.token.generation()) {
            Some("execution_generation")
        } else if freshness.network_epoch != self.route {
            Some("network_epoch")
        } else {
            None
        };
        if let Some(reason) = changed {
            return Err(self.changed(boundary, reason));
        }
        Ok(())
    }
    fn initial(&self, boundary: &'static str) -> Result<(), BrowserError> {
        loop {
            self.current()?;
            if let Some(state) = try_guard(&self.state)? {
                if let Some(freshness) = try_guard(&self.freshness)? {
                    self.matches(&state, &freshness, self.revision, boundary)?;
                    if !Arc::ptr_eq(&state.evidence.inputs, &self.evidence.inputs) {
                        return Err(self.changed(boundary, "input_evidence"));
                    }
                    if !Arc::ptr_eq(&state.evidence.outputs, &self.evidence.outputs) {
                        return Err(self.changed(boundary, "output_evidence"));
                    }
                    if state.chain.tip != self.chain.tip {
                        return Err(self.changed(boundary, "chain_tip"));
                    }
                    return Ok(());
                }
            }
            crate::wallet::wait::pause(Duration::from_millis(5))?;
        }
    }
    fn marker(
        &self,
        kind: &Kind,
        command: Option<command_outcomes::RecordedCommand>,
    ) -> Result<ExecutionPermit, BrowserError> {
        self.initial("before_marker")?;

        loop {
            self.current()?;
            if let Some(mut holder) = try_guard(&self.commands)? {
                let _invoked = self.token.begin()?;
                self.current()?;
                kind.check_chain(&self.chain)?;
                if let Some(command) = command {
                    command.mark_invoked(&mut holder, &self.token)?;
                }
                drop(holder);

                self.initial("after_marker")?;
                return Ok(_invoked);
            }
            crate::wallet::wait::pause(Duration::from_millis(5))?;
        }
    }
    fn finish(
        &self,
        written: Written,
        psbt: bitcoin::psbt::Psbt,
        kind: Kind,
        command: Option<command_outcomes::RecordedCommand>,
        now: u64,
    ) -> Result<Completed, BrowserError> {
        loop {
            self.current()?;
            if let Some(mut state) = try_guard(&self.state)? {
                if let Some(freshness) = try_guard(&self.freshness)? {
                    self.matches(
                        &state,
                        &freshness,
                        self.revision,
                        "before_review_association",
                    )?;
                    if let Some(runtime) = try_guard(&self.wallet.inner)? {
                        wallet_store::ensure_resolved(&runtime)?;
                        if crate::wallet::read_mutation_revision(&runtime.connection)? as u64
                            != written.revision
                        {
                            return Err(
                                self.changed("before_review_association", "wallet_revision")
                            );
                        }
                        // Retain the original read-set. A competing proposal may
                        // invalidate advice, but cannot rebuild this candidate.
                        match &kind {
                            Kind::Payment { reserved } => {
                                if state
                                    .member
                                    .reserved_outpoints()
                                    .map_err(core_error)?
                                    != *reserved
                                {
                                    return Err(self
                                        .changed("before_review_association", "reserved_inputs"));
                                }
                            }
                            Kind::Replacement {
                                parent,
                                inputs,
                                authority,
                            } => {
                                let original = state
                                    .member
                                    .review_motion(&self.evidence, parent)
                                    .map_err(core_error)?;
                                if original.inputs() != inputs
                                    || state.member.review_authority_id(&original) != *authority
                                {
                                    return Err(self.changed(
                                        "before_review_association",
                                        "replacement_authority",
                                    ));
                                }
                            }
                        }
                        let _continuation = self.token.begin()?;
                        self.current()?;
                        let evidence = &written.evidence;
                        let review = match kind {
                            Kind::Payment { .. } => {
                                state
                                    .member
                                    .review_payment_at(evidence, &psbt.serialize(), "", now)
                            }
                            Kind::Replacement { parent, .. } => {
                                state.member.review_musig2_replacement(
                                    evidence,
                                    &self.chain,
                                    &parent,
                                    &psbt.serialize(),
                                    "",
                                    now,
                                )
                            }
                        }
                        .map_err(|error| prepare_spend_error(PrepareStage::ReviewPayment, error))?;
                        // Once review retention starts, finish its exact association
                        // even if live authority expires. Never invent a new draft.
                        if let Some(command) = command {
                            let (intent, request) = command.association();
                            state
                                .member
                                .associate_preparation_intent(&review, intent, request)
                                .map_err(core_error)?;
                        }

                        let facts = match payment_projection(
                            review.txid(),
                            review.payment(),
                            state.context.identity.network.bitcoin(),
                        ) {
                            Ok(facts) => facts,
                            Err(error) => {
                                let _ = state
                                    .member
                                    .discard_preparation(&review.txid(), review.incarnation());
                                return Err(prepare_mobile_error(
                                    PrepareStage::PaymentProjection,
                                    error,
                                ));
                            }
                        };
                        state.evidence = evidence.clone();
                        state.revision = state.revision.saturating_add(1);
                        state
                            .project_motions(evidence, &self.chain)
                            .map_err(|error| {
                                prepare_mobile_error(PrepareStage::ProjectMotions, error)
                            })?;
                        state.execution_now = now;
                        let detail = state.proposal_detail_native(&review.txid(), now)?;
                        let completed = Completed {
                            review: Arc::new(BrowserTableReview {
                                review: Reviewed::Payment(review),
                                facts,
                                detail,
                            }),
                            revision: state.revision,
                        };
                        if crate::wallet::read_mutation_revision(&runtime.connection)? as u64
                            != written.revision
                        {
                            return Err(self.changed("after_review_association", "wallet_revision"));
                        }
                        self.current()?;
                        return Ok(completed);
                    }
                }
            }
            crate::wallet::wait::pause(Duration::from_millis(5))?;
        }
    }
}
impl CommitJob {
    fn dispatch(
        source: Arc<Source>,
        worker: wallet_store::Completion<Completed>,
        lease: Arc<CommitLease>,
        candidate: crate::wallet::WalletMutationCandidate,
        psbt: bitcoin::psbt::Psbt,
        kind: Kind,
        now: u64,
        command: Option<command_outcomes::RecordedCommand>,
    ) -> Result<Self, BrowserError> {
        let marker = source.clone();
        let effect = source.clone();
        let finish = source.clone();
        let task = worker.start_after_then(
            (source.clone(), lease.clone()),
            move || {
                marker
                    .marker(&kind, command)
                    .map(|permit| (permit, kind))
                    .map_err(|error| prepare_mobile_error(PrepareStage::CommitCandidate, error))
            },
            move |(_invoked, kind), runtime| {
                effect.current()?;
                kind.check_chain(&effect.chain)?;

                let committed = wallet_store::persist(
                    runtime,
                    candidate,
                    crate::wallet::electrum_sync::CommitMetadata::default(),
                );
                let committed = committed
                    .map_err(|error| prepare_mobile_error(PrepareStage::CommitCandidate, error))?;

                committed.promote_current(runtime, &effect.token, effect.deadline, || {
                    effect.current()
                })?;

                let revision = crate::wallet::read_mutation_revision(&runtime.connection)? as u64;
                let evidence = LocalWalletView::from_wallet(&runtime.wallet)?;
                if crate::wallet::read_mutation_revision(&runtime.connection)? as u64 != revision {
                    return Err(stale());
                }
                Ok((
                    Written {
                        _invoked,
                        evidence,
                        revision,
                    },
                    kind,
                ))
            },
            move |(written, kind)| finish.finish(written, psbt, kind, command, now),
        )?;
        Ok(Self {
            lease: Some(lease),
            phase: Phase::Writing(task),
            source,
        })
    }
    pub(super) fn poll(&mut self) -> Poll<Result<Arc<BrowserTableReview>, BrowserError>> {
        let result = (|| match std::mem::replace(&mut self.phase, Phase::Done) {
            Phase::Writing(mut task) => {
                match task.poll() {
                    Poll::Pending => self.phase = Phase::Writing(task),
                    Poll::Ready(result) => self.phase = Phase::Publishing(result?),
                }
                Ok(Poll::Pending)
            }
            Phase::Publishing(completed) => {
                self.source.current()?;
                if let Some(state) = try_guard(&self.source.state)? {
                    if let Some(freshness) = try_guard(&self.source.freshness)? {
                        self.source.matches(
                            &state,
                            &freshness,
                            completed.revision,
                            "review_delivery",
                        )?;
                        let _publish = self.source.token.begin()?;
                        self.source.current()?;
                        return Ok(Poll::Ready(Ok(completed.review)));
                    }
                }
                self.phase = Phase::Publishing(completed);
                Ok(Poll::Pending)
            }
            Phase::Done => Err(invalid("preparation completion already consumed")),
        })();
        let result = match result {
            Ok(poll) => poll,
            Err(error) => Poll::Ready(Err(error)),
        };
        if result.is_ready() {
            // Result delivery ends this controller's duty even if its caller
            // retains the consumed job. Any running worker keeps its own lease.
            self.lease.take();
        }
        result
    }
}
