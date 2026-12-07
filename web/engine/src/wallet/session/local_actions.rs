//! Local application actions retain their original arguments and execution.
//! Lock/capacity waits precede invocation; mutations are never retried.
//! Read-only observations may repeat, within the same owner and bound. A fully
//! completed opening may refresh its projection, retaining its saved-visit receipt.
//! Cancellation withholds delivery, not the completion of an admitted write.
use super::*;
use crate::wallet::{
    native_task,
    network_runtime::{ExecutionError, ExecutionToken},
};
use roundtable::app::local::StateResult;
use roundtable::elapsed::Deadline as NativeDeadline;
use roundtable::runtime::{stages, time, SharedClock};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    task::Poll,
};

pub use roundtable::app::local::Action as BrowserTableLocalAction;

pub enum BrowserTableLocalActionResult {
    Snapshot {
        snapshot: BrowserTableSnapshot,
    },
    Repair {
        status: BrowserTableTallyRepairStatus,
    },
    SoftwareCustodyWords {
        words: Vec<String>,
    },
    PublicDescriptors {
        descriptors: BrowserPublicDescriptors,
    },
    PublicAgreement {
        bytes: Option<Vec<u8>>,
    },
    InvitationDiagnostics {
        diagnostics: BrowserTableInvitationDiagnostics,
    },
    OpenedProposal {
        opening: BrowserTableProposalOpening,
    },
    ProposalQuery {
        result: BrowserTableProposalQueryResult,
    },
    ScreenProjection {
        screen: BrowserTableScreenProjection,
    },
}
impl BrowserTableLocalActionResult {
    pub(super) fn snapshot(self) -> Result<BrowserTableSnapshot, BrowserError> {
        match self {
            Self::Snapshot { snapshot } => Ok(snapshot),
            _ => Err(invalid("local action result kind mismatch")),
        }
    }
    pub(super) fn repair(self) -> Result<BrowserTableTallyRepairStatus, BrowserError> {
        match self {
            Self::Repair { status } => Ok(status),
            _ => Err(invalid("local action result kind mismatch")),
        }
    }
}
// Words stay private and zeroize if canceled, abandoned or refused before delivery.
// Conversion to the FFI value happens only after the sequence's delivery gate.
enum Output {
    State(StateResult),
    Public(BrowserTableLocalActionResult),
    Words(Zeroizing<Vec<String>>),
    Proposal(proposal_open::Ready),
    Query(proposal_queries::Ready),
    Screen(screen_projection::Ready),
}
impl Output {
    fn finish(self) -> BrowserTableLocalActionResult {
        match self {
            Self::State(StateResult::Snapshot { snapshot }) => {
                BrowserTableLocalActionResult::Snapshot { snapshot }
            }
            Self::State(StateResult::Repair { status }) => {
                BrowserTableLocalActionResult::Repair { status }
            }
            Self::Public(value) => value,

            Self::Proposal(ready) => BrowserTableLocalActionResult::OpenedProposal {
                opening: ready.value,
            },
            Self::Query(ready) => BrowserTableLocalActionResult::ProposalQuery {
                result: ready.value,
            },
            Self::Screen(ready) => BrowserTableLocalActionResult::ScreenProjection {
                screen: ready.value,
            },
            Self::Words(mut words) => BrowserTableLocalActionResult::SoftwareCustodyWords {
                words: std::mem::take(&mut *words),
            },
        }
    }
    fn snapshot(self) -> Result<BrowserTableSnapshot, BrowserError> {
        match self {
            Self::State(StateResult::Snapshot { snapshot }) => Ok(snapshot),
            Self::State(StateResult::Repair { .. }) => {
                Err(invalid("local action result kind mismatch"))
            }
            Self::Public(value) => value.snapshot(),
            Self::Words(_) | Self::Proposal(_) | Self::Query(_) | Self::Screen(_) => {
                Err(invalid("local action result kind mismatch"))
            }
        }
    }
}
trait NativeLocalAction {
    fn owner(&self, session: &BrowserTableSession) -> Result<ExecutionToken, BrowserError>;
    fn operation(&self) -> Option<&'static str>;
}
impl NativeLocalAction for BrowserTableLocalAction {
    fn owner(&self, session: &BrowserTableSession) -> Result<ExecutionToken, BrowserError> {
        if self.passive() {
            // This existing lifetime ends with the exported session. Foreground
            // adoption/revocation cannot manufacture or disable local maintenance.
            let owner = session.wallet_open_owner.clone();
            owner.check()?;
            Ok(owner)
        } else {
            session.execution.capture()
        }
    }
    fn operation(&self) -> Option<&'static str> {
        match self {
            Self::ApproveFormation { .. } => Some("formation.approve"),
            Self::RejectFormation => Some("formation.reject"),
            Self::RetryFormation => Some("formation.retry"),
            _ => None,
        }
    }
}
fn advice_deferred(
    state: &SessionState,
    action: &BrowserTableLocalAction,
) -> Result<bool, BrowserError> {
    if state.local_continuation_ready() {
        return Ok(true);
    }
    let reading = state.delivery_read_priority()?;

    if reading {
        let foreground_review = match action {
            BrowserTableLocalAction::OpenProposal { .. } => true,
            BrowserTableLocalAction::ProjectScreen {
                selected_txid: Some(txid),
            } => {
                state.tally_projection.review_screen_available(txid)
                    && !state.protocol_storage_pending()
                    && !state.wallet_open.pending()
            }
            _ => false,
        };
        return Ok(!foreground_review || !state.opening_handoff.opening_available());
    }
    let _ = action;
    Ok(reading)
}
fn claim_opening_turn(state: &mut SessionState) -> Result<(), BrowserError> {
    if state.delivery_read_priority()? && !state.opening_handoff.claim_opening() {
        return Err(screen_projection::deferred());
    }
    let _ = state;
    Ok(())
}
pub(super) fn software_custody_words(state: &SessionState) -> Result<Vec<String>, BrowserError> {
    seeded_custody::words_from_blob(&*state.custody.bytes)
}

pub(super) fn public_descriptors(
    state: &SessionState,
) -> Result<BrowserPublicDescriptors, BrowserError> {
    let wallet = state
        .wallet
        .as_ref()
        .ok_or_else(|| invalid("wallet formation is incomplete"))?;
    wallet.public_descriptors()
}

pub(super) fn public_agreement(state: &SessionState) -> Result<Option<Vec<u8>>, BrowserError> {
    state.member.public_agreement().map_err(core_error)
}

pub(super) fn invitation_diagnostics(
    state: &SessionState,
) -> Result<BrowserTableInvitationDiagnostics, BrowserError> {
    let review = state
        .member
        .negotiation_invitation_status(state.execution_now)
        .map_err(core_error)?
        .ok_or_else(|| invalid("negotiation missing"))?;
    let proof = state
        .member
        .negotiation_refusals()
        .map_err(core_error)?
        .into_iter()
        .next();
    let canceled = state.member.is_cancelled();
    Ok(BrowserTableInvitationDiagnostics {
        delivery: None,
        service_eligible: review.service_active,
        service_deadline_unix: Some(review.service_deadline),
        relay_active: review.service_active,
        next_wake_unix: review.next_wake,
        retry_available: canceled,
        context_fingerprint: invitations::fingerprint(state.member.context()),
        table_name: state.context.name.clone(),
        threshold: u32::from(state.context.identity.threshold),
        participant_count: count_u32(state.context.identity.members),
        initial_member_name: state.context.initial_member_name.clone(),
        local_decision: if review.approved {
            BrowserTableInvitationDecision::AcceptedInstalled
        } else if review.decided {
            BrowserTableInvitationDecision::Rejected
        } else {
            BrowserTableInvitationDecision::Undecided
        },
        canceled,
        rejecting_seat: proof.as_ref().map(|p| u32::from(p.seat()) + 1),
        cancellation_id: proof.map(|p| hex(&p.id())),
        certified: state.member.is_certified(),
        member_present: true,
        relay_count: count_u32(state.context.relay_sets.formation().len()),
        acknowledged_relay_count: 0,
        notification_pending: canceled && review.service_active,
        retry_at: review.next_wake,
    })
}

/// These are the original native mutation bodies, shared by compatibility calls
/// and the retained adapter. No write is repeated after a partial/error outcome.
enum Effect {
    Opening(proposal_open::Effect),
    Query(proposal_queries::Effect),
    Screen(screen_projection::Effect),
}
fn apply(
    state: &mut SessionState,
    inner: &Arc<Mutex<SessionState>>,
    action: &BrowserTableLocalAction,
    now: u64,
    screen: Option<&screen_projection::Context>,
    mut admit: impl FnMut(Effect) -> Result<(), BrowserError>,
) -> Result<Output, BrowserError> {
    use BrowserTableLocalAction as A;
    #[cfg(all(debug_assertions, feature = "owned-network-qualification"))]
    let mut refresh_cost =
        matches!(action, A::RefreshExecution).then(|| super::phase_cost::Trace::new("refresh"));
    macro_rules! mark_refresh {
        ($phase:literal) => {
            #[cfg(all(debug_assertions, feature = "owned-network-qualification"))]
            if let Some(trace) = &mut refresh_cost {
                trace.mark($phase);
            }
        };
    }
    // Compatibility calls share the same finite explicit-opening allowance.
    // Private continuations and ordinary advisory-read priority are unchanged.
    if action.proposal_advice() && advice_deferred(state, action)? {
        return Err(screen_projection::deferred());
    }
    match action {
        A::ProjectScreen { selected_txid } => {
            if state.delivery_read_priority()? {
                claim_opening_turn(state)?;
                state.tally_projection.take_review_observation();
            }
            return screen
                .ok_or_else(|| invalid("screen projection context missing"))?
                .run(state, selected_txid.clone(), now, |effect| {
                    admit(Effect::Screen(effect))
                })
                .map(Output::Screen);
        }
        A::OpenProposal { txid } => {
            claim_opening_turn(state)?;
            return proposal_open::open(state, txid, now, |effect| admit(Effect::Opening(effect)))
                .map(Output::Proposal);
        }
        A::QueryProposals { query } => {
            return proposal_queries::run(state, query, now, |effect| admit(Effect::Query(effect)))
                .map(Output::Query);
        }
        A::SoftwareCustodyWords => {
            return software_custody_words(state).map(|words| Output::Words(Zeroizing::new(words)))
        }
        A::PublicDescriptors => {
            return public_descriptors(state).map(|descriptors| {
                Output::Public(BrowserTableLocalActionResult::PublicDescriptors { descriptors })
            })
        }
        A::PublicAgreement => {
            return public_agreement(state).map(|bytes| {
                Output::Public(BrowserTableLocalActionResult::PublicAgreement { bytes })
            })
        }
        A::InvitationDiagnostics => {
            return invitation_diagnostics(state).map(|diagnostics| {
                Output::Public(BrowserTableLocalActionResult::InvitationDiagnostics { diagnostics })
            })
        }
        A::Snapshot => {}
        A::RefreshExecution => {
            state.execution_now = now;
            let ready = state.poll_storage_completion(inner)?;
            mark_refresh!("storage");
            if !state.protocol_storage_pending() {
                state.ensure_wallet(inner)?;
            }
            mark_refresh!("wallet");
            if !ready || state.wallet_open.pending() {
                return state
                    .execution_snapshot()
                    .map(|snapshot| Output::State(StateResult::Snapshot { snapshot }));
            }
            state
                .member
                .refresh_formation_execution(now)
                .map_err(core_error)?;
            mark_refresh!("formation");
            // Expiry can remove an execution lease even if the next write fails.
            #[cfg(all(debug_assertions, feature = "owned-network-qualification"))]
            if std::env::var_os("MDK_TALLY_TRACE").is_some() {
                eprintln!(
                    "Proposal display revision: cause=execution-refresh before={}",
                    state.revision
                );
            }
            state.revision = state.revision.saturating_add(1);
        }
        A::ApproveFormation { candidate_id } => {
            use bdk_wallet::bitcoin::hex::FromHex;
            let candidate = <[u8; 32]>::from_hex(candidate_id)
                .map_err(|_| invalid("candidate identity is invalid"))?;
            state
                .member
                .approve_formation(candidate, now)
                .map_err(core_error)?;
            state.revision = state.revision.saturating_add(1);
            state.execution_now = now;
            state.ensure_wallet(inner)?;
        }
        A::RejectFormation => {
            state.member.reject_formation(now).map_err(core_error)?;
            state.revision = state.revision.saturating_add(1);
            state.execution_now = now;
        }
        A::RetryFormation => {
            state.execution_now = now;
            state.member.retry_formation(now).map_err(core_error)?;
            state.revision = state.revision.saturating_add(1);
        }
        A::ResumeDelivery => {
            state
                .member
                .activate_signing_delivery(now)
                .map_err(core_error)?;
            state.execution_now = now;
            state.revision = state.revision.saturating_add(1);
        }
        A::Republish { txid } => {
            let txid =
                Txid::from_str(txid).map_err(|_| invalid("invalid transaction identifier"))?;
            state
                .member
                .republish_motion(&txid, now)
                .map_err(core_error)?;
            state.revision = state.revision.saturating_add(1);
        }
        A::CheckSavedSignatures { txid } => {
            let id = parse_txid(txid)?;
            let evidence = state.evidence.clone();
            let result = state
                .member
                .request_tally_repair(&evidence, &id)
                .map_err(core_error)?;
            state.execution_now = now;
            state.tally_projection.select(id);
            state.refresh_tally_projections(&evidence)?;
            return Ok(Output::State(StateResult::Repair {
                status: tally_status::tally_repair_projection(result),
            }));
        }
        A::Hide { txid } => {
            state
                .member
                .hide_proposal(&parse_txid(txid)?)
                .map_err(core_error)?;
            state.execution_now = now;
            state.revision = state.revision.saturating_add(1);
        }
        A::Restore { txid } => {
            state
                .member
                .restore_proposal(&parse_txid(txid)?)
                .map_err(core_error)?;
            state.execution_now = now;
            state.revision = state.revision.saturating_add(1);
        }
        A::AcknowledgeClosures { high_water } => {
            state
                .member
                .acknowledge_proposal_closures(*high_water)
                .map_err(core_error)?;
            state.execution_now = now;
            state.revision = state.revision.saturating_add(1);
        }
        A::DiscardPreparation { txid, incarnation } => {
            state
                .member
                .discard_preparation(&parse_txid(txid)?, *incarnation)
                .map_err(core_error)?;
            state.execution_now = now;
            state.revision = state.revision.saturating_add(1);
        }
        A::StopPaymentWork { txid } => {
            state
                .member
                .stop_payment_work(&parse_txid(txid)?, now)
                .map_err(core_error)?;
            state.execution_now = now;
            state.revision = state.revision.saturating_add(1);
        }
    }
    let snapshot = if matches!(action, A::RefreshExecution) {
        state.execution_snapshot()?
    } else {
        state.snapshot()?
    };
    Ok(Output::State(StateResult::Snapshot { snapshot }))
}
fn logged(
    log: &developer_log::DeveloperLogContext,
    action: &BrowserTableLocalAction,
    run: impl FnOnce() -> Result<Output, BrowserError>,
) -> Result<Output, BrowserError> {
    if matches!(action, BrowserTableLocalAction::OpenProposal { .. }) {
        let log = log.operation("payment.open");
        let started = Instant::now();
        // `run` releases Member before diagnostic logging, as compatibility does.
        let result = run();
        match &result {
            Ok(Output::Proposal(ready)) => bitcoin_event(
                &log,
                "payment.open",
                "completed",
                Some(&ready.value.txid),
                "Proposal opened",
                || serde_json::json!({"elapsed_ms": elapsed_millis(started)}),
            ),
            Err(error) => record_bitcoin_failure(&log, "payment.open", None, started, error),
            _ => (),
        }
        return result;
    }
    match action.operation() {
        Some(name) => logged_formation_action_with_log(log, name, || run()?.snapshot())
            .map(|snapshot| Output::State(StateResult::Snapshot { snapshot })),
        None => {
            let result = run();
            #[cfg(debug_assertions)]
            if matches!(&result, Err(BrowserError::Protocol { .. }))
                && std::env::var_os("MDK_TALLY_TRACE").is_some()
            {
                let kind = match action {
                    BrowserTableLocalAction::RefreshExecution => "refresh_execution",
                    BrowserTableLocalAction::ResumeDelivery => "resume_delivery",
                    BrowserTableLocalAction::ProjectScreen { .. } => "project_screen",
                    BrowserTableLocalAction::Snapshot => "snapshot",
                    _ => "other",
                };
                eprintln!("Tally local action refused: action={kind} reason=protocol");
            }
            if action.passive() {
                if let Ok(Output::State(StateResult::Snapshot { snapshot })) = &result {
                    if matches!(action, BrowserTableLocalAction::Snapshot)
                        || !snapshot.storage_pending
                    {
                        log.observe_state(snapshot);
                    }
                }
            }
            result
        }
    }
}
pub(super) fn synchronous(
    session: &BrowserTableSession,
    action: BrowserTableLocalAction,
    now: u64,
) -> Result<BrowserTableLocalActionResult, BrowserError> {
    let token = action.owner(session)?;
    let screen = matches!(action, BrowserTableLocalAction::ProjectScreen { .. })
        .then(|| screen_projection::Context::capture(session));
    logged(&session.developer_log(), &action, || {
        let mut state = match &action {
            BrowserTableLocalAction::CheckSavedSignatures { .. } => {
                session.try_state("public evidence check is busy")?
            }
            BrowserTableLocalAction::Snapshot => session.try_projection_state()?,
            BrowserTableLocalAction::RefreshExecution => {
                session.try_state("storage completion owner is busy")?
            }
            _ => session.lock()?,
        };
        let _invocation = token.begin()?;
        apply(
            &mut state,
            &session.inner,
            &action,
            now,
            screen.as_ref(),
            |_| token.check().map_err(Into::into),
        )
    })
    .map(Output::finish)
}
struct Gate {
    canceled: AtomicBool,
    clock: SharedClock,
    bound: time::Deadline,
}
impl Gate {
    fn check(&self) -> Result<(), ExecutionError> {
        if self.canceled.load(Ordering::Acquire) {
            return Err(ExecutionError::Canceled);
        }
        self.bound
            .check(
                self.clock
                    .sample()
                    .map_err(|_| ExecutionError::Canceled)?
                    .monotonic,
            )
            .map_err(|_| ExecutionError::Deadline)
    }
    fn cancel(&self) {
        self.canceled.store(true, Ordering::Release);
    }
}
#[derive(Clone, Copy)]
enum Work {
    Invoke,
    RefreshOpening(proposal_open::Completed),
}
#[cfg(all(debug_assertions, feature = "owned-network-qualification"))]
mod owned_opening_trace;
macro_rules! opening_wait {
    ($source:expr, $wait:ident) => {
        #[cfg(all(debug_assertions, feature = "owned-network-qualification"))]
        if let Some(trace) = &$source.opening_trace {
            trace.hit(owned_opening_trace::Wait::$wait);
        }
    };
}
struct Source {
    #[cfg(all(debug_assertions, feature = "owned-network-qualification"))]
    opening_trace: Option<owned_opening_trace::Trace>,
    inner: Arc<Mutex<SessionState>>,
    token: ExecutionToken,
    gate: Arc<Gate>,
    action: BrowserTableLocalAction,

    handoff_pending: Arc<AtomicBool>,
    now: u64,
    log: developer_log::DeveloperLogContext,
    screen: Option<screen_projection::Context>,
}
impl Source {
    fn current(&self) -> Result<stages::Current, BrowserError> {
        self.token.check()?;
        Ok(stages::Current {
            owner: self.token.portable_owner()?,
            now: self
                .gate
                .clock
                .sample()
                .map_err(|_| ExecutionError::Canceled)?
                .monotonic,
        })
    }

    fn run(&self, work: Work) -> Result<stages::Next<Work, Output>, BrowserError> {
        opening_wait!(self, Worker);

        self.current()?;
        let mut state = match self.inner.try_lock() {
            Ok(state) => state,
            Err(std::sync::TryLockError::WouldBlock) => {
                opening_wait!(self, Member);
                return if self.screen.is_some() {
                    Err(screen_projection::deferred())
                } else {
                    Ok(stages::Next::Work(work))
                };
            }
            Err(std::sync::TryLockError::Poisoned(_)) => {
                return Err(invalid("local action requires reopening"))
            }
        };

        self.current()?;
        if matches!(self.action, BrowserTableLocalAction::OpenProposal { .. })
            && (state.protocol_storage_pending() || state.wallet_open.pending())
        {
            // A foreground open can be the only job still polling the session. Collect one
            // turn of work the original storage owner already admitted, then release Member.
            // Recheck this opening's original owner, deadline and evidence on its next turn.
            if state.protocol_storage_pending() {
                opening_wait!(self, Storage);
                state.settle_unowned(&self.inner, Settle::Protocol)?;
            } else {
                opening_wait!(self, Wallet);
                state.poll_wallet_open()?;
            }
            return Ok(stages::Next::Work(work));
        }
        if self.action.proposal_advice() && advice_deferred(&state, &self.action)? {
            #[cfg(all(debug_assertions, feature = "owned-network-qualification"))]
            if let Some(trace) = &self.opening_trace {
                trace.hit(if state.local_continuation_ready() {
                    owned_opening_trace::Wait::LocalContinuation
                } else {
                    owned_opening_trace::Wait::DeliveryRead
                });
            }
            // A retained query/opening waits before invocation using its original
            // owner/deadline. Screen observations defer immediately. Dropping the
            // state guard lets the original public read or private continuation
            // progress through the independent protocol worker.
            return if self.screen.is_some() {
                Err(screen_projection::deferred())
            } else {
                Ok(stages::Next::Work(work))
            };
        }
        if matches!(self.action, BrowserTableLocalAction::QueryProposals { .. })
            && (state.protocol_storage_pending() || state.wallet_open.pending())
        {
            #[cfg(all(debug_assertions, feature = "owned-network-qualification"))]
            if let Some(trace) = &self.opening_trace {
                trace.hit(if state.protocol_storage_pending() {
                    owned_opening_trace::Wait::Storage
                } else {
                    owned_opening_trace::Wait::Wallet
                });
            }
            return Ok(stages::Next::Work(work));
        }

        if self.action.proposal_advice()
            && state.receive_projection_owed()
            && !state.protocol_storage_pending()
            && !state.wallet_open.pending()
            && !state.delivery_read_priority()?
        {
            // The committed receive already owes this public update. Coalesce
            // it before rebuilding another detail/screen, then release Member
            // for the independent protocol worker before invoking the original
            // query. Use this read's captured lifetime/deadline, never a new
            // relay owner: local presentation must also progress while offline.
            state.execution_now = self.now;
            opening_wait!(self, ReceiveProjection);
            let projected = state.project_received_turn(&self.token)?;
            if projected && matches!(self.action, BrowserTableLocalAction::OpenProposal { .. }) {
                // Preserve one admission opportunity across this deliberate
                // Member release. Otherwise a fresh receive can immediately
                // replace the projection debt and starve the original opening.
                // Share the completed-output handoff: no consecutive yields,
                // renewed bound, skipped storage duty or new review authority.
                self.handoff_pending.store(true, Ordering::Release);
                let revision = state.revision;
                state.opening_handoff.record(
                    revision,
                    self.token.clone(),
                    Arc::downgrade(&self.handoff_pending),
                );
            }
            drop(state);

            return Ok(stages::Next::Work(work));
        }

        if matches!(
            self.action,
            BrowserTableLocalAction::StopPaymentWork { .. }
                | BrowserTableLocalAction::DiscardPreparation { .. }
                | BrowserTableLocalAction::CheckSavedSignatures { .. }
        ) && state.protocol_storage_pending()
        {
            // No invocation has started. Preserve this exact action/owner/time
            // while the independent storage owner completes; never retry the mutation.
            return Ok(stages::Next::Work(work));
        }
        #[cfg(debug_assertions)]
        let trace = std::env::var_os("MDK_TALLY_TRACE").is_some().then(|| {
            let kind = match self.action {
                BrowserTableLocalAction::RefreshExecution => "refresh",
                BrowserTableLocalAction::ProjectScreen { .. } => "screen",
                BrowserTableLocalAction::QueryProposals { .. } => "query",
                BrowserTableLocalAction::OpenProposal { .. } => "opening",
                _ => "other",
            };
            (kind, Instant::now())
        });
        let result = logged(&self.log, &self.action, || {
            let _invocation = self.token.begin()?;

            opening_wait!(self, Invoked);
            let mut admit = |effect| {
                // Consume the effect classification in all builds; only the pause
                // is test-specific. Every real boundary uses the same original gate.
                let point = match effect {
                    Effect::Screen(screen_projection::Effect::Detail(
                        proposals::DetailEffect::Maintenance,
                    )) => 15,
                    Effect::Screen(screen_projection::Effect::Detail(
                        proposals::DetailEffect::VerifiedIndex,
                    )) => 16,
                    Effect::Screen(screen_projection::Effect::Detail(
                        proposals::DetailEffect::DetailsChecked,
                    )) => 17,
                    Effect::Screen(screen_projection::Effect::Snapshot) => 18,
                    Effect::Opening(proposal_open::Effect::InitialDetail(
                        proposals::DetailEffect::Maintenance,
                    )) => 3,
                    Effect::Opening(proposal_open::Effect::InitialDetail(
                        proposals::DetailEffect::VerifiedIndex,
                    )) => 4,
                    Effect::Opening(proposal_open::Effect::InitialDetail(
                        proposals::DetailEffect::DetailsChecked,
                    )) => 5,
                    Effect::Opening(proposal_open::Effect::Viewed) => 6,
                    Effect::Opening(proposal_open::Effect::ReviewDetail(
                        proposals::DetailEffect::Maintenance,
                    )) => 7,
                    Effect::Opening(proposal_open::Effect::ReviewDetail(
                        proposals::DetailEffect::VerifiedIndex,
                    )) => 8,
                    Effect::Opening(proposal_open::Effect::ReviewDetail(
                        proposals::DetailEffect::DetailsChecked,
                    )) => 9,
                    Effect::Query(proposal_queries::Effect::Maintenance) => 11,
                    Effect::Query(proposal_queries::Effect::Detail(
                        proposals::DetailEffect::Maintenance,
                    )) => 12,
                    Effect::Query(proposal_queries::Effect::Detail(
                        proposals::DetailEffect::VerifiedIndex,
                    )) => 13,
                    Effect::Query(proposal_queries::Effect::Detail(
                        proposals::DetailEffect::DetailsChecked,
                    )) => 14,
                };

                let _ = point;
                self.current()?;

                Ok(())
            };
            let result = match work {
                Work::Invoke => apply(
                    &mut state,
                    &self.inner,
                    &self.action,
                    self.now,
                    self.screen.as_ref(),
                    &mut admit,
                ),
                Work::RefreshOpening(completed) => match &self.action {
                    BrowserTableLocalAction::OpenProposal { txid } => {
                        claim_opening_turn(&mut state)?;
                        proposal_open::refresh(&mut state, txid, self.now, completed, |effect| {
                            admit(Effect::Opening(effect))
                        })
                        .map(Output::Proposal)
                    }
                    _ => Err(invalid("opening continuation requires original opening")),
                },
            };

            {
                let revision = match &result {
                    Ok(Output::Proposal(ready)) => Some(ready.revision),
                    Ok(Output::Screen(ready)) if ready.value.projection.is_some() => {
                        Some(ready.revision)
                    }
                    _ => None,
                };
                if let Some(revision) = revision {
                    // Completed screens share the opening's single admission
                    // opportunity. Pending-storage snapshots get no notice;
                    // all original delivery gates remain independently checked.
                    self.handoff_pending.store(true, Ordering::Release);
                    state.opening_handoff.record(
                        revision,
                        self.token.clone(),
                        Arc::downgrade(&self.handoff_pending),
                    );
                }
            }
            // As in the compatibility API, diagnostic observation follows the
            // Member unlock; logging cannot invert that lock order.
            drop(state);

            result
        });
        #[cfg(debug_assertions)]
        if let Some((kind, started)) = trace {
            // The Member is unlocked above. Emit only closed operation kinds,
            // durations and outcome, never action arguments or returned values.
            eprintln!(
                "Tally local action timing: kind={kind} work_us={} ok={}",
                started.elapsed().as_micros(),
                result.is_ok()
            );
        }
        match result {
            // Read-only observations may wait for an existing receipt. Expiry
            // and every other mutating action still run exactly once.
            Err(BrowserError::Execution {
                status: crate::wallet::BrowserExecutionStatus::Deferred,
                ..
            }) if self.action.passive()
                && !matches!(
                    self.action,
                    BrowserTableLocalAction::RefreshExecution
                        | BrowserTableLocalAction::OpenProposal { .. }
                        | BrowserTableLocalAction::QueryProposals { .. }
                        | BrowserTableLocalAction::ProjectScreen { .. }
                ) =>
            {
                Ok(stages::Next::Work(work))
            }
            result => result.map(stages::Next::Output),
        }
    }
}
struct Host {
    source: Arc<Source>,
}
impl stages::Host for Host {
    type Work = Work;
    type Task = native_task::Task<Result<stages::Next<Work, Output>, BrowserError>>;
    type Output = Output;
    type Value = BrowserTableLocalActionResult;
    type Error = BrowserError;
    fn current(&mut self) -> Result<stages::Current, BrowserError> {
        self.source.current()
    }
    fn refusal(reason: stages::Refusal) -> BrowserError {
        match reason {
            stages::Refusal::Owner => ExecutionError::Canceled.into(),
            stages::Refusal::Time(_) => ExecutionError::Deadline.into(),
            stages::Refusal::Consumed => invalid("local action already consumed"),
        }
    }
    fn terminal(error: BrowserError) -> BrowserError {
        error
    }
    fn stop(&mut self) {
        self.source.gate.cancel();
    }
    fn dispatch(&mut self, work: Work) -> Result<stages::Dispatch<Work, Self::Task>, BrowserError> {
        let source = self.source.clone();
        opening_wait!(source, Dispatch);

        Ok(
            match native_task::Task::spawn("table-local-action", move || source.run(work)) {
                Ok(task) => stages::Dispatch::Started(task),
                Err(BrowserError::Execution {
                    status: crate::wallet::BrowserExecutionStatus::Limited,
                    ..
                }) => {
                    opening_wait!(self.source, Capacity);
                    if self.source.screen.is_some() {
                        return Err(screen_projection::deferred());
                    }
                    stages::Dispatch::Pending(work)
                }
                Err(error) => return Err(error),
            },
        )
    }
    fn poll_task(
        &mut self,
        task: &mut Self::Task,
        _: bool,
    ) -> stages::TaskPoll<Work, Self::Output, BrowserError> {
        task.poll().map(|r| r.and_then(|r| r))
    }
    fn can_deliver(&mut self, output: &Self::Output) -> Poll<Result<(), BrowserError>> {
        let revision = match output {
            Output::Query(ready) => Some(ready.revision),
            Output::Screen(ready) => Some(ready.revision),
            _ => None,
        };
        if let Some(revision) = revision {
            #[allow(unused_mut)]
            let mut state = match self.source.inner.try_lock() {
                Ok(state) => state,
                // Computation has finished. Keep the same result and request
                // while the next nonblocking poll waits to recheck its revision.
                Err(std::sync::TryLockError::WouldBlock) => {
                    opening_wait!(self.source, DeliveryMember);
                    return Poll::Pending;
                }
                Err(_) => return Poll::Ready(Err(invalid("proposal opening requires reopening"))),
            };
            let pending_screen =
                matches!(output, Output::Screen(ready) if ready.value.snapshot.storage_pending);
            let current_revision = state.revision;
            let revision_changed = current_revision != revision;
            let storage_pending = state.protocol_storage_pending() && !pending_screen;
            if revision_changed || storage_pending {
                return Poll::Ready(Err(if self.source.screen.is_some() {
                    screen_projection::deferred()
                } else {
                    ExecutionError::Canceled.into()
                }));
            }
            if let Output::Screen(ready) = output {
                match self
                    .source
                    .screen
                    .as_ref()
                    .expect("screen context")
                    .can_deliver(ready)
                {
                    Poll::Ready(Ok(())) => (),
                    other => return other,
                }
                return Poll::Ready(self.source.current().map(|_| {
                    if let Some(detail) = ready
                        .value
                        .projection
                        .as_ref()
                        .and_then(|p| p.selected_detail.as_ref())
                    {
                        state.tally_projection.screen_delivered(detail);
                    }
                }));
            }
        }
        Poll::Ready(self.source.current().map(|_| ()))
    }
    fn delivery(
        &mut self,
        output: &Self::Output,
    ) -> Poll<Result<stages::Delivery<Work>, BrowserError>> {
        if let Output::Proposal(ready) = output {
            #[allow(unused_mut)]
            let mut state = match self.source.inner.try_lock() {
                Ok(state) => state,
                Err(std::sync::TryLockError::WouldBlock) => {
                    opening_wait!(self.source, DeliveryMember);
                    return Poll::Pending;
                }
                Err(_) => return Poll::Ready(Err(invalid("proposal opening requires reopening"))),
            };
            let revision_changed = state.revision != ready.revision;
            let storage_pending = state.protocol_storage_pending();
            if revision_changed || storage_pending {
                drop(state);
                opening_wait!(self.source, DeliveryRefresh);
                // Only successful output carries this receipt. No failed or
                // ambiguous invocation enters this path. Background work keeps
                // running; refresh waits under the original pre-invocation gates.

                self.source.handoff_pending.store(false, Ordering::Release);
                #[cfg(all(debug_assertions, feature = "owned-network-qualification"))]
                if std::env::var_os("MDK_TALLY_TRACE").is_some() {
                    eprintln!("Tally opening delivery continuation: revision_changed={revision_changed} storage_pending={storage_pending}");
                }
                return Poll::Ready(
                    self.source
                        .current()
                        .map(|_| stages::Delivery::Continue(Work::RefreshOpening(ready.completed))),
                );
            }
            return Poll::Ready(self.source.current().map(|_| {
                state.tally_projection.review_opened(&ready.value);
                stages::Delivery::Ready
            }));
        }
        self.can_deliver(output)
            .map(|result| result.map(|()| stages::Delivery::Ready))
    }
    fn finish(output: Self::Output) -> Self::Value {
        output.finish()
    }
}
struct Job {
    flow: stages::Sequence<Work, <Host as stages::Host>::Task, Output, BrowserError>,
    host: Host,
}

pub struct BrowserTableLocalActionJob {
    inner: Mutex<Option<Job>>,
    source: Arc<Source>,
    finished: AtomicBool,
}
impl BrowserTableLocalActionJob {
    fn build(
        session: Arc<BrowserTableSession>,
        action: BrowserTableLocalAction,
        now: u64,
        request: Option<ExecutionToken>,
        context: Option<BrowserTableOperationContext>,
    ) -> Result<Arc<Self>, BrowserError> {
        if let BrowserTableLocalAction::OpenProposal { txid } = &action {
            parse_txid(txid)?;
        }
        if let BrowserTableLocalAction::QueryProposals { query } = &action {
            proposal_queries::validate(query)?;
        }
        if let BrowserTableLocalAction::ProjectScreen {
            selected_txid: Some(txid),
        } = &action
        {
            parse_txid(txid)?;
        }
        let screen = matches!(action, BrowserTableLocalAction::ProjectScreen { .. })
            .then(|| screen_projection::Context::capture(&session));

        let owner = action.owner(&session)?;
        if let Some(request) = &request {
            request.check()?;
        }
        let end = [
            Some(
                NativeDeadline::after(Duration::from_secs(10))
                    .map_err(|_| ExecutionError::Deadline)?,
            ),
            owner.deadline(),
            request.as_ref().and_then(ExecutionToken::deadline),
        ]
        .into_iter()
        .flatten()
        .reduce(NativeDeadline::intersect)
        .ok_or(ExecutionError::Deadline)?;
        let clock = SharedClock::new().map_err(|_| ExecutionError::Canceled)?;
        let bound = time::Deadline::after(
            clock
                .sample()
                .map_err(|_| ExecutionError::Canceled)?
                .monotonic,
            end.remaining().ok().ok_or(ExecutionError::Deadline)?,
        )
        .map_err(|_| ExecutionError::Deadline)?;
        let gate = Arc::new(Gate {
            canceled: AtomicBool::new(false),
            clock,
            bound,
        });
        let condition = gate.clone();
        let token = owner.restricted(move || {
            if let Some(request) = &request {
                request.check()?;
            }
            condition.check()
        });
        let flow = stages::Sequence::new(owner.portable_owner()?, bound, Work::Invoke);
        let source = Arc::new(Source {
            #[cfg(all(debug_assertions, feature = "owned-network-qualification"))]
            opening_trace: owned_opening_trace::Trace::new(&action),
            inner: session.inner.clone(),
            screen,

            token,
            gate,
            action,

            handoff_pending: Arc::new(AtomicBool::new(false)),
            now,
            log: context.as_ref().map_or_else(
                || session.developer_log(),
                |context| session.developer_log().with_operation(context),
            ),
        });
        Ok(Arc::new(Self {
            inner: Mutex::new(Some(Job {
                flow,
                host: Host {
                    source: source.clone(),
                },
            })),
            source,
            finished: AtomicBool::new(false),
        }))
    }
}

impl BrowserTableLocalActionJob {
    pub fn new(
        session: Arc<BrowserTableSession>,
        action: BrowserTableLocalAction,
        now: u64,
    ) -> Result<Arc<Self>, BrowserError> {
        Self::build(session, action, now, None, None)
    }
    /// A request may shorten the operation's ceiling; waits never renew it.

    pub fn with_request(
        session: Arc<BrowserTableSession>,
        action: BrowserTableLocalAction,
        now: u64,
        request: Arc<crate::wallet::BrowserExecutionHandle>,
    ) -> Result<Arc<Self>, BrowserError> {
        Self::build(session, action, now, Some(request.token()), None)
    }

    pub fn open_proposal(
        session: Arc<BrowserTableSession>,
        txid: String,
        now: u64,
        request: Arc<crate::wallet::BrowserExecutionHandle>,
        context: Option<BrowserTableOperationContext>,
    ) -> Result<Arc<Self>, BrowserError> {
        Self::build(
            session,
            BrowserTableLocalAction::OpenProposal { txid },
            now,
            Some(request.token()),
            context,
        )
    }
    pub fn poll(&self) -> Result<Option<BrowserTableLocalActionResult>, BrowserError> {
        opening_wait!(self.source, Poll);
        let mut inner = match self.inner.try_lock() {
            Ok(inner) => inner,
            Err(std::sync::TryLockError::WouldBlock) => return Ok(None),
            Err(std::sync::TryLockError::Poisoned(_)) => {
                self.cancel();
                return Err(invalid("local action requires reopening"));
            }
        };
        let job = inner
            .as_mut()
            .ok_or_else(|| invalid("local action already consumed"))?;
        let running = job.flow.stage() == stages::Stage::Running;
        let mut result = job.flow.poll(&mut job.host);
        if matches!(
            self.source.action,
            BrowserTableLocalAction::RefreshExecution
                | BrowserTableLocalAction::OpenProposal { .. }
                | BrowserTableLocalAction::ProjectScreen { .. }
        ) && running
            && result.is_pending()
            && job.flow.stage() == stages::Stage::Delivering
        {
            // Inspect the already-computed result without an avoidable host
            // scheduling turn. A stale successful opening queues a projection
            // refresh for a later poll; errors never retry. No I/O waits here.

            result = job.flow.poll(&mut job.host);
        }
        match result {
            Poll::Pending => Ok(None),
            Poll::Ready(result) => {
                if let Err(BrowserError::Protocol { details }) = &result {
                    match self.source.action {
                        BrowserTableLocalAction::RefreshExecution => {
                            self.source.log.member_refusal("execution.refresh", details)
                        }
                        BrowserTableLocalAction::ResumeDelivery => {
                            self.source.log.member_refusal("delivery.resume", details)
                        }
                        _ => {}
                    }
                }
                #[cfg(all(debug_assertions, feature = "owned-network-qualification"))]
                if let Some(trace) = &self.source.opening_trace {
                    trace.finish(result.as_ref().err());
                }

                self.source.handoff_pending.store(false, Ordering::Release);
                inner.take();
                self.finished.store(true, Ordering::Release);
                result.map(Some)
            }
        }
    }
    pub fn cancel(&self) {
        self.source.handoff_pending.store(false, Ordering::Release);
        self.source.gate.cancel();
    }
    pub fn is_finished(&self) -> bool {
        self.finished.load(Ordering::Acquire)
    }
}
impl Drop for BrowserTableLocalActionJob {
    fn drop(&mut self) {
        self.cancel();
    }
}
