//! Shared native delivery resources. Retaining these handles retains the original
//! Member and bindings, but never the exported UI session whose Drop revokes them.
use super::*;
use crate::wallet::network_runtime::ExecutionToken;
use roundtable::elapsed::Deadline as NativeDeadline;
use roundtable::{runtime::stages, socket::hub::Authority};

// Scheduling metadata only, captured once by a private job. It never grants
// signing authority; all original current-state gates run on every resumed phase.
pub(super) type SigningWork = Option<([u8; 32], u8)>;
pub(super) type SigningStep = stages::Next<SigningWork, BrowserTableSnapshot>;

#[path = "signing_continuation.rs"]
mod signing_continuation;

#[path = "broadcast_completion.rs"]
mod broadcast_completion;

// Tests stand in for the Member's open signing read at the relay turn's signing
// step; with no stand-in set, each call reaches the Member.

/// Original relay capabilities, captured before an asynchronous request waits.
/// A queued request cannot recapture foreground permission or a retired socket.
pub(super) struct Admission {
    owner: ExecutionToken,
    visible: Option<ExecutionToken>,
    relay: Authority,
    formation: Authority,
}
impl Admission {
    pub(super) fn check(&self) -> Result<(), BrowserError> {
        self.owner.check()?;
        if let Some(visible) = &self.visible {
            visible.check()?;
        }
        if !self.relay.is_current() || !self.formation.is_current() {
            return Err(crate::wallet::network_runtime::ExecutionError::Canceled.into());
        }
        Ok(())
    }
    pub(super) fn revoke(&self) {
        self.relay.revoke();
        self.formation.revoke();
    }
}

pub(super) struct Context {
    admission: Option<Arc<Admission>>,
    pub(super) inner: Arc<Mutex<SessionState>>,
    execution: Arc<crate::wallet::network_runtime::ExecutionBinding>,
    visible_execution: Arc<crate::wallet::network_runtime::ExecutionBinding>,
    relay_execution: Arc<relay_execution::RelayExecution>,
    formation_relay_execution: Arc<relay_execution::RelayExecution>,
    visible_relay_execution: Arc<relay_execution::VisibleRelayExecution>,
    pub(super) backend: Arc<Mutex<BackendConnection>>,
    developer_log: Arc<Mutex<developer_log::DeveloperLogContext>>,
}
// Internal scheduling result: the optional outer drain must return an offered
// local handoff to its caller before admitting another relay turn. It carries
// no authority and is never exported as part of a wallet snapshot.
struct RelayTurn {
    snapshot: BrowserTableSnapshot,
    local_handoff: bool,
}
impl RelayTurn {
    fn continued(snapshot: BrowserTableSnapshot) -> Self {
        Self {
            snapshot,
            local_handoff: false,
        }
    }

    fn handoff(snapshot: BrowserTableSnapshot) -> Self {
        Self {
            snapshot,
            local_handoff: true,
        }
    }
}

impl Context {
    pub(super) fn capture(session: &BrowserTableSession) -> Self {
        Self {
            admission: None,
            inner: session.inner.clone(),
            execution: session.execution.clone(),
            visible_execution: session.visible_execution.clone(),
            relay_execution: session.relay_execution.clone(),
            formation_relay_execution: session.formation_relay_execution.clone(),
            visible_relay_execution: session.visible_relay_execution.clone(),
            backend: session.backend.clone(),
            developer_log: session.developer_log.clone(),
        }
    }

    fn capture_admission(&self, owner: &ExecutionToken) -> Result<Arc<Admission>, BrowserError> {
        let visible = match self.visible_execution.capture() {
            Ok(token) => Some(token),
            Err(BrowserError::Execution {
                status:
                    crate::wallet::BrowserExecutionStatus::Canceled
                    | crate::wallet::BrowserExecutionStatus::Deadline,
                ..
            }) => None,
            Err(failure) => return Err(failure),
        };
        let relay_authority = self.relay_execution.capture(owner)?;
        let formation_authority = match &visible {
            Some(visible) => self.visible_relay_execution.capture(owner, visible)?,
            None => self.formation_relay_execution.capture(owner)?,
        };
        Ok(Arc::new(Admission {
            owner: owner.clone(),
            visible,
            relay: relay_authority,
            formation: formation_authority,
        }))
    }
    pub(super) fn retain_relay(
        &mut self,
        owner: &ExecutionToken,
    ) -> Result<Arc<Admission>, BrowserError> {
        let admission = self.capture_admission(owner)?;
        admission.check()?;
        self.admission = Some(admission.clone());
        Ok(admission)
    }
    pub(super) fn drive_captured(
        &self,
        now: u64,
        parent: &developer_log::DeveloperLogContext,
        end: NativeDeadline,
        owner: &ExecutionToken,
        operation: &ExecutionToken,
    ) -> Result<BrowserTableSnapshot, BrowserError> {
        self.drive_relay_turn(now, parent, Some(end), Some(owner), Some(operation), false)
            .map(|turn| turn.snapshot)
    }
    /// A stale scheduling hint cannot fall through into general relay work.
    /// This uses existing evidence and preserves any invoked completion duty.
    pub(super) fn continue_signing_captured(
        &self,
        now: u64,
        end: NativeDeadline,
        owner: &ExecutionToken,
        operation: &ExecutionToken,
        resume: SigningWork,
    ) -> Result<SigningStep, BrowserError> {
        let started = Instant::now();
        let admission = self
            .admission
            .as_ref()
            .ok_or_else(|| invalid("signing continuation requires retained admission"))?;

        let turn = signing_continuation::Turn::new(now, started, end, owner, operation, admission);

        let mut state = match self.signing_state(&turn)? {
            std::task::Poll::Ready(state) => state,
            std::task::Poll::Pending => {
                turn.check()?;
                // Only an already-captured component can survive a busy slice.
                // A fresh public phase cannot invent private work metadata.
                return match resume {
                    Some(_) => Ok(stages::Next::Work(resume)),
                    None => Err(BrowserError::Execution {
                        status: crate::wallet::BrowserExecutionStatus::Deferred,
                        details: "signing completion owner is busy".into(),
                    }),
                };
            }
        };

        state.execution_now = now;
        let ready = state.poll_storage_completion(&self.inner)?;

        let ready = if !ready && resume.is_some() {
            // Resuming this component may dispatch adoption of its completed
            // receipt. Use the same bounded slice already used between its
            // private phases, releasing the Member while that work runs.
            // Keep the original component and every original authority check;
            // a still-pending receipt yields at the existing slice boundary.
            match self.wait_signing_completion(state, &turn)? {
                std::task::Poll::Ready((settled, ready)) => {
                    state = settled;
                    ready
                }
                std::task::Poll::Pending => return Ok(stages::Next::Work(resume)),
            }
        } else {
            ready
        };
        owner.check()?;
        operation.check()?;
        admission.check()?;
        if end.remaining().is_err() {
            return Err(crate::wallet::network_runtime::ExecutionError::Deadline.into());
        }
        if !ready {
            return match resume {
                Some(_) => Ok(stages::Next::Work(resume)),
                None => state.execution_snapshot().map(stages::Next::Output),
            };
        }

        if resume.is_some() && state.member.tally_signing_component() != resume {
            return state.execution_snapshot().map(stages::Next::Output);
        }
        let _turn = operation.begin()?;
        state.member.set_transport_authorities(
            admission.relay.clone(),
            admission.formation.clone(),
            admission.visible.is_some(),
        );
        if !state.signing_continuation_ready() {
            return state.execution_snapshot().map(stages::Next::Output);
        }
        state.ensure_wallet(&self.inner)?;
        if state.wallet_open.pending() {
            return state.execution_snapshot().map(stages::Next::Output);
        }

        {
            self.continue_signing_component(state, &turn, resume)
        }
    }

    /// Local public work retains the same native admission and completion duty.
    /// A stale hint cannot fall through to relay driving or private signing.
    pub(super) fn continue_public_inbox_captured(
        &self,
        now: u64,
        end: NativeDeadline,
        owner: &ExecutionToken,
        operation: &ExecutionToken,
    ) -> Result<BrowserTableSnapshot, BrowserError> {
        let mut state = self.state_within(end, "public verification owner is busy")?;
        state.execution_now = now;
        if !state.poll_storage_completion(&self.inner)? {
            return state.execution_snapshot();
        }
        owner.check()?;
        operation.check()?;
        let admission = self
            .admission
            .as_ref()
            .ok_or_else(|| invalid("public continuation requires retained admission"))?;
        admission.check()?;
        let _turn = operation.begin()?;
        state.member.set_transport_authorities(
            admission.relay.clone(),
            admission.formation.clone(),
            admission.visible.is_some(),
        );
        if !state.member.public_inbox_continuation_ready() || state.signing_continuation_ready() {
            return state.execution_snapshot();
        }
        state.ensure_wallet(&self.inner)?;
        if state.wallet_open.pending() {
            return state.execution_snapshot();
        }
        let evidence = state.evidence.clone();
        let progress = state
            .member
            .continue_public_inbox_until(&evidence, now, end);

        let ready = {
            // Preserve an invoked write even if later deadline/authority checks fail.
            state.capture_tally_storage(operation);
            state.poll_tally_worker(&self.inner)?
        };

        match progress {
            Err(roundtable::table::member::SpendError::Store(error))
                if error != roundtable::store::LedgerError::Capacity =>
            {
                return Err(core_error(error))
            }
            Err(_) | Ok(true) => state.revision = state.revision.saturating_add(1),
            Ok(false) => {}
        }
        if !ready || state.protocol_storage_pending() {
            return state.execution_snapshot();
        }
        operation.check()?;
        admission.check()?;
        state.execution_snapshot()
    }

    fn developer_log(&self) -> developer_log::DeveloperLogContext {
        self.developer_log
            .lock()
            .map(|log| log.clone())
            .unwrap_or_default()
    }
}
impl Context {
    pub(super) fn deliver_owed_captured(
        &self,
        end: NativeDeadline,
        endpoint: Option<&str>,
        now: u64,
        token: &crate::wallet::network_runtime::ExecutionToken,
    ) -> Result<BrowserTableSnapshot, BrowserError> {
        let end = token.deadline().map_or(end, |limit| limit.intersect(end));
        self.deliver_until(end, endpoint, now, token, token)
    }

    pub(super) fn deliver_until(
        &self,
        end: NativeDeadline,
        endpoint: Option<&str>,
        now: u64,
        owner: &ExecutionToken,
        original_operation: &ExecutionToken,
    ) -> Result<BrowserTableSnapshot, BrowserError> {
        self.deliver_stage(end, endpoint, now, owner, original_operation)
            .map(|(snapshot, _)| snapshot)
    }

    /// The drain, and whether a payment's delivery stopped only because this
    /// thread cannot wait.
    ///
    /// While delivery is owed the drain takes a relay turn, waits 20 ms for the
    /// relay to answer, and takes the next, until its budget is spent. Natively
    /// it waits here, so the answer is always `false`. A browser worker cannot
    /// wait inside a call: its relay traffic arrives only once the call has
    /// returned. There the drain stops after one turn, and for a payment says
    /// so: the job that called takes the next turn as its next stage, against
    /// the same original budget (`relay_jobs`).
    ///
    /// Only for a payment. Opening the app also owes delivery, for as long as
    /// its activation lasts, with no payment to move. In a browser everything
    /// else runs on this one thread and cannot wait for the engine either, so
    /// a drain that ran on through that would crowd out opening the wallet and
    /// the person's own actions. There it keeps the host's pace.
    pub(super) fn deliver_stage(
        &self,
        end: NativeDeadline,
        endpoint: Option<&str>,
        now: u64,
        owner: &ExecutionToken,
        original_operation: &ExecutionToken,
    ) -> Result<(BrowserTableSnapshot, bool), BrowserError> {
        let token = original_operation.restricted(move || {
            if end.remaining().is_err() {
                Err(crate::wallet::network_runtime::ExecutionError::Deadline)
            } else {
                Ok(())
            }
        });
        let token = &token;
        let started = Instant::now();
        token.check()?;
        let mut snapshot = {
            let mut state = self.state_guarded(end, "delivery owner is busy", token)?;
            state.execution_now = now;
            if !state.poll_storage_completion(&self.inner)? {
                return state.execution_snapshot().map(|snapshot| (snapshot, false));
            }
            state.execution_snapshot()?
        };
        let mut chain_checked = false;
        let could_not_wait = std::cell::Cell::new(false);

        let progress = (|| {
            for step in 0..64 {
                token.check()?;
                if end.remaining().is_err() || snapshot.phase != BrowserTablePhase::Formed {
                    break;
                }
                let at = now.saturating_add(started.elapsed().as_secs());
                let (delivery_owed, payment_owed) = {
                    let mut state = self.state_guarded(end, "delivery owner is busy", token)?;
                    state.execution_now = at;
                    if !state.poll_storage_completion(&self.inner)? {
                        snapshot = state.execution_snapshot()?;
                        return Ok(());
                    }
                    let delivery = state
                        .member
                        .signing_delivery_deadline(at)
                        .map_err(core_error)?
                        .is_some();
                    let payment = delivery
                        && state
                            .member
                            .payment_delivery_deadline(at)
                            .map_err(core_error)?
                            .is_some();
                    (delivery, payment)
                };
                if !delivery_owed {
                    // The hosts drive a formed, service-eligible table only through
                    // this call, and a formed table owes its formation publication
                    // for days: the last approver forms before its approval is sent.
                    // With no activated delivery to drain, reading the table
                    // takes one relay turn including formation, inside this same
                    // original deadline. The host paces the next turn.
                    if step == 0 {
                        snapshot = self
                            .drive_relay_turn(
                                at,
                                &self.developer_log(),
                                Some(end),
                                Some(owner),
                                Some(token),
                                true,
                            )?
                            .snapshot;
                    }
                    break;
                }
                let needs_chain = snapshot.work.broadcast
                    || snapshot.motions.iter().any(|m| {
                        m.musig2
                            .as_ref()
                            .is_some_and(|s| s.state == "needs_chain_refresh")
                            || m.frost
                                .as_ref()
                                .is_some_and(|s| s.state == "needs_chain_refresh")
                    });
                if !chain_checked
                    && needs_chain
                    && end.remaining().unwrap_or_default() >= Duration::from_secs(6)
                {
                    if let Some(endpoint) = endpoint {
                        snapshot = self.refresh_chain_logged(
                            endpoint.to_owned(),
                            at,
                            Some(token),
                            &self.developer_log(),
                            Some(end),
                            false,
                        )?;
                        if snapshot.storage_pending {
                            return Ok(());
                        }
                        chain_checked = true;
                        continue;
                    }
                }
                let turn = self.drive_relay_turn(
                    at,
                    &self.developer_log(),
                    Some(end),
                    Some(owner),
                    Some(token),
                    // Startup keeps its existing bounded drain, while also
                    // sending the final formation approval. Payment delivery
                    // retains priority over formation within its original budget.
                    !payment_owed,
                )?;
                snapshot = turn.snapshot;
                if turn.local_handoff || snapshot.storage_pending {
                    return Ok(());
                }

                if self
                    .state_guarded(end, "delivery owner is busy", token)?
                    .local_continuation_ready()
                {
                    // The original local continuation keeps its next turn,
                    // whether chain acquisition is still pending or just finished.
                    // An optional relay drain must not age a fresh sample before
                    // the dedicated signing job can recheck every original gate.
                    return Ok(());
                }
                if !snapshot.execution.service_eligible {
                    break;
                }
                if snapshot.execution.next_wake_unix.is_some_and(|wake| {
                    wake > at.saturating_add(end.remaining().unwrap_or_default().as_secs())
                }) {
                    break;
                }
                let pause = Duration::from_millis(20).min(end.remaining().unwrap_or_default());
                if !pause.is_zero() && crate::wallet::wait::pause(pause).is_err() {
                    could_not_wait.set(payment_owed);
                    break;
                }
            }
            Ok(())
        })();
        match progress {
            Err(BrowserError::Execution {
                status: crate::wallet::BrowserExecutionStatus::Deadline,
                ..
            }) if end.remaining().is_err() => {
                // Exhausting this optional drain's budget returns its last
                // captured projection. It does not start a new read/turn or
                // hide loss of the original owner, clock or parent deadline.
                original_operation.check()?;
            }
            result => result?,
        }
        Ok((snapshot, could_not_wait.get()))
    }

    pub(super) fn drive_relay_logged(
        &self,
        current_time_seconds: u64,
        parent: &developer_log::DeveloperLogContext,
    ) -> Result<BrowserTableSnapshot, BrowserError> {
        self.drive_relay_until(current_time_seconds, parent, None, None)
    }

    fn drive_relay_until(
        &self,
        current_time_seconds: u64,
        parent: &developer_log::DeveloperLogContext,
        deadline: Option<NativeDeadline>,
        captured: Option<&crate::wallet::network_runtime::ExecutionToken>,
    ) -> Result<BrowserTableSnapshot, BrowserError> {
        self.drive_relay_turn(
            current_time_seconds,
            parent,
            deadline,
            captured,
            None,
            false,
        )
        .map(|turn| turn.snapshot)
    }

    fn drive_relay_turn(
        &self,
        current_time_seconds: u64,
        parent: &developer_log::DeveloperLogContext,
        deadline: Option<NativeDeadline>,
        captured: Option<&crate::wallet::network_runtime::ExecutionToken>,
        operation: Option<&ExecutionToken>,
        include_formation: bool,
    ) -> Result<RelayTurn, BrowserError> {
        let log = parent.operation("relay.drive");
        let _observation = log.nostr_scope();
        // Finishing an invoked store write is independent of new relay/chain
        // admission. In particular a revoked token or a pending chain read may
        // not strand its receipt or discard already-computed public output.
        {
            let mut state = match deadline {
                // Retained application jobs already run on an owned worker.
                // Spend their original budget waiting for the local lock,
                // rather than ending the turn behind a concurrent projection.
                // Receipt completion still precedes new transport admission.
                Some(until) => self.state_within(until, "storage completion owner is busy")?,
                None => self.try_state("storage completion owner is busy")?,
            };

            state.execution_now = current_time_seconds;

            log_signing_attempts(
                &log,
                state.context.wallet_kind,
                state.member.take_tally_attempts(),
            );
            let ready = state.poll_storage_completion(&self.inner)?;
            if !state.protocol_storage_pending() {
                if let Some(operation) = operation {
                    operation.check()?;
                }
                state.ensure_wallet(&self.inner)?;
            }
            if !ready || state.wallet_open.pending() {
                return state.execution_snapshot().map(RelayTurn::continued);
            }
        }
        if let Some(operation) = operation {
            operation.check()?;
        }
        let relay_token = captured
            .cloned()
            .map(Ok)
            .unwrap_or_else(|| self.execution.capture())?;
        let admission = match &self.admission {
            Some(admission) => admission.clone(),
            None => self.capture_admission(&relay_token)?,
        };
        admission.check()?;

        {
            let operation = operation.unwrap_or(&relay_token);
            let mut state = self.chain_state(deadline, Some(operation))?;
            relay_token.check()?;
            let _turn = operation.begin()?;
            admission.check()?;
            state.member.set_transport_authorities(
                admission.relay.clone(),
                admission.formation.clone(),
                admission.visible.is_some(),
            );
            state.execution_now = current_time_seconds;
            if state.yield_before_chain_for_public_inbox() {
                // Expose a ready retained public step after adopting storage,
                // before another receive can hide it behind pending storage.
                // The existing public job still owns verification. This shared
                // handoff cannot postpone consecutive receive admissions.
                return state.execution_snapshot().map(RelayTurn::handoff);
            }
            if state.yield_before_chain_for_opening() {
                // Original storage completion precedes this boundary. Give a
                // completed opening or its completed projection one turn before chain acquisition or
                // public reads can introduce another revision/storage effect.
                // The pending-chain path must pass the same boundary. No chain
                // sample is consumed here; ordinary snapshot expiry still runs.
                // The predicate never defers two consecutive admissions.
                return state.execution_snapshot().map(RelayTurn::handoff);
            }
        }

        let tally_observation =
            self.refresh_tally_observation(operation.unwrap_or(&relay_token), deadline)?;
        let mut state = match deadline {
            Some(until) => self.state_within(until, "delivery owner is busy")?,
            None => self.lock()?,
        };
        // Captured before the member lock: hiding or replacing the owner while
        // waiting must not let a stale turn replace a newer transport binding.
        relay_token.check()?;
        let operation = operation.unwrap_or(&relay_token);
        let _turn = operation.begin()?;
        admission.check()?;
        state.member.set_transport_authorities(
            admission.relay.clone(),
            admission.formation.clone(),
            admission.visible.is_some(),
        );
        state.execution_now = current_time_seconds;
        state.ensure_wallet(&self.inner)?;
        if state.wallet_open.pending() {
            return state.execution_snapshot().map(RelayTurn::continued);
        }

        if state.yield_new_receive_for_opening() {
            // Chain acquisition released Member after the early check. Honor a
            // completion from that interval before any new public read/receive
            // can own storage or advance revision. This final check also closes
            // a non-yielding admission; the early negative check did not reset
            // the shared nonconsecutive-turn budget. Original receipts and
            // private/public continuations still take precedence.
            return state.execution_snapshot().map(RelayTurn::handoff);
        }

        match tally_observation {
            tally_chain::Refresh::Unchanged => {}
            tally_chain::Refresh::Pending(episode) => {
                // Yield before the potentially four-second relay turn: holding
                // a completed three-second chain sample behind that turn would
                // make every async observation expire before consumption.
                // Existing controllers honor next_wake even during relay
                // backoff; this wake polls local work without retrying relays.
                state.member.clear_tally_chain();
                // A queued public checkpoint/EOSE has no Bitcoin dependency.
                // An eligible read can return true while still waiting for the
                // network. Give each existing read one bounded poll; only actual
                // storage obligations stop this pass. Never run the broader
                // Member turn that can allocate or enter private work.

                type PublicRead =
                    fn(&mut Member, u64) -> Result<bool, roundtable::table::member::SpendError>;
                for (_index, poll) in [
                    Member::poll_tally_signing_read as PublicRead,
                    Member::poll_tally_peer_read,
                    Member::poll_tally_supply_exchange_read,
                    Member::poll_tally_delivery_read,
                ]
                .into_iter()
                .enumerate()
                {
                    operation.check()?;
                    admission.check()?;
                    if state.protocol_storage_pending()
                        || deadline.is_some_and(|end| end.remaining().is_err())
                    {
                        break;
                    }
                    #[cfg(debug_assertions)]
                    let trace = std::env::var_os("MDK_TALLY_TRACE")
                        .is_some()
                        .then(Instant::now);
                    let eligible =
                        poll(&mut state.member, current_time_seconds).map_err(core_error)?;
                    if eligible {
                        if _index == 3 {
                            state.opening_handoff.delivery_polled();
                        }
                        state.capture_tally_storage(operation);
                        state.poll_tally_worker(&self.inner)?;
                    }
                    #[cfg(debug_assertions)]
                    if let Some(started) = trace {
                        eprintln!("Tally native public poll: at={current_time_seconds} kind={} eligible={eligible} storage={} work_us={}",
                            ["signing", "peer", "supply", "handoff"][_index],
                            state.protocol_storage_pending(), started.elapsed().as_micros());
                    }
                }
                if let Some(end) = deadline {
                    let original = state.member.tally_peer_read_token();
                    drop(state);
                    self.poll_existing_peer_slice(
                        end,
                        current_time_seconds,
                        operation,
                        &admission,
                        original,
                    )?;
                    state = self.state_guarded(end, "peer read owner is busy", operation)?;
                }
                if let Some(end) = deadline {
                    drop(state);

                    let completion =
                        self.finish_tally_observation_slice(episode, end, operation)?;
                    state = self.chain_state(deadline, Some(operation))?;
                    operation.check()?;
                    admission.check()?;
                    if let tally_chain::Refresh::Observed(sample) = completion {
                        state.observe_relay_tally(&sample)?;
                    }
                }
                let mut snapshot = state.execution_snapshot()?;
                let wake = current_time_seconds.saturating_add(1);
                snapshot.execution.next_wake_unix = Some(
                    snapshot
                        .execution
                        .next_wake_unix
                        .map_or(wake, |old| old.min(wake)),
                );
                return Ok(RelayTurn::continued(snapshot));
            }
            tally_chain::Refresh::Unavailable => state.member.clear_tally_chain(),
            tally_chain::Refresh::Observed(sample) => {
                state.member.clear_tally_chain();
                state.observe_relay_tally(&sample)?;
            }
        }
        operation.check()?;
        // Step an open signing read on every relay turn that gets here, not only on
        // turns that hold a pending chain read (above) or a saved receipt (drive_once).
        // One public poll (`Member::poll_tally_signing_read`): it takes what has
        // arrived for the read (`Exchange::advance`) and stops at recovered or confirmed
        // evidence. It begins no attempt, renews no deadline, binds nothing and makes no
        // payment signature; it may answer a relay's login challenge (a NIP-42 proof
        // with the stream key) under the read's own deadline, as any step of it may.
        //
        // The turn ends here only if the poll left a save to account for, or resumed
        // a saved reply. After a resume the ordinary path could step the same read
        // again and re-read the relay whose reply was just resumed, which is not done
        // here. Every other outcome goes on to the ordinary path, which queues this
        // turn's receive.

        if state.member.tally_signing_read_pollable() {
            admission.check()?;
            if !state.protocol_storage_pending()
                && deadline.is_none_or(|end| end.remaining().is_ok())
            {
                #[cfg(debug_assertions)]
                let trace = std::env::var_os("MDK_TALLY_TRACE")
                    .is_some()
                    .then(Instant::now);
                let resumes = state.member.tally_signing_receipt_ready();
                let stepped = state
                    .member
                    .poll_tally_signing_read(current_time_seconds)
                    .map_err(core_error)?;
                if stepped {
                    // As in the pending-chain branch. A signing save is the Member's
                    // own completion; nothing raw is captured.
                    state.capture_tally_storage(operation);
                    state.poll_tally_worker(&self.inner)?;
                }
                let storage = state.protocol_storage_pending();
                #[cfg(debug_assertions)]
                if let Some(started) = trace {
                    eprintln!("Tally native public poll: at={current_time_seconds} kind=signing-turn stepped={stepped} resumed={} storage={storage} work_us={}",
                        resumes && stepped, started.elapsed().as_micros());
                }
                if storage || (resumes && stepped) {
                    return state.execution_snapshot().map(RelayTurn::continued);
                }
            }
        }

        if state.project_received_turn(operation)? {
            // Completion polling can happen through another API. Retain this
            // admitted projection turn before taking another courier batch.
            let snapshot = state.execution_snapshot()?;
            drop(state);
            log.observe_state(&snapshot);
            return Ok(RelayTurn::continued(snapshot));
        }
        // A history-only poll uses the connected courier. Let a normal turn
        // load a newly committed proposer envelope from the outbox first.

        if !state.member.take_tally_proposer_outbox_turn()
            && !state.member.tally_payment_continuation_pending()
            && state
                .member
                .poll_tally_delivery_read(current_time_seconds)
                .map_err(core_error)?
        {
            // Finish the already-open public cut before speculative payment or
            // supply work. A retained payment continuation (including a waiting
            // signing read or refusal) keeps its ordinary turn. This poll cannot
            // reconnect, start a new cut, renew its deadline or award Checked;
            // storage accounting still precedes the next receive. Advisory
            // projection stays owed until this cut finishes or loses eligibility;
            // the normal validator alone can award Checked.
            state.opening_handoff.delivery_polled();
            state.capture_tally_storage(operation);
            state.poll_tally_worker(&self.inner)?;
            return state.execution_snapshot().map(RelayTurn::continued);
        }

        let evidence = state.evidence.clone();
        let turn = match deadline {
            Some(end) if include_formation => state.member.drive_once_including_formation_until(
                &evidence,
                &WallClock,
                current_time_seconds,
                end,
            ),
            Some(end) => {
                state
                    .member
                    .drive_once_until(&evidence, &WallClock, current_time_seconds, end)
            }
            None => state
                .member
                .drive_once(&evidence, &WallClock, current_time_seconds),
        }
        .map_err(core_error)?;

        if let Some(refusal) = state.member.take_tally_record_refusal() {
            self.developer_log().signing_record_refused(refusal);
        }
        #[cfg(debug_assertions)]
        if std::env::var_os("MDK_TALLY_TRACE").is_some() {
            eprintln!("Tally native drive result: at={current_time_seconds} cooperative={} arrivals={} storage={}",
                turn.cooperative_yield, turn.arrivals, state.protocol_storage_pending());
        }

        {
            state.capture_tally_storage(operation);
            if !state.poll_tally_worker(&self.inner)? {
                return state.execution_snapshot().map(RelayTurn::continued);
            }
        }
        if state.protocol_storage_pending() {
            return state.execution_snapshot().map(RelayTurn::continued);
        }

        if let Some(end) = deadline {
            let original = state.member.tally_peer_read_token();
            drop(state);
            self.poll_existing_peer_slice(
                end,
                current_time_seconds,
                operation,
                &admission,
                original,
            )?;
            state = self.state_guarded(end, "peer read owner is busy", operation)?;
            if state.protocol_storage_pending() {
                return state.execution_snapshot().map(RelayTurn::continued);
            }
        }
        // The admitted turn has accounted all received effects. A later
        // projection/opening is new work and must still have permission.
        operation.check()?;

        state.revision = state.revision.saturating_add(1);
        state.ensure_wallet(&self.inner)?;
        if state.wallet_open.pending() {
            return state.execution_snapshot().map(RelayTurn::continued);
        }
        if turn.arrivals > 0 || state.member.is_formed() {
            let evidence = state.evidence.clone();
            let chain = state.chain.clone();
            state.project_motions(&evidence, &chain)?;
        }
        let snapshot = state.execution_snapshot()?;
        drop(state);
        log.observe_state(&snapshot);
        Ok(RelayTurn::continued(snapshot))
    }
}

impl Context {
    /// Spend only this admitted turn's remaining budget on an already-open
    /// asynchronous peer read. No broad courier pass, discovery, chain request,
    /// nonce supply or private continuation is started by this slice.

    fn poll_existing_peer_slice(
        &self,
        end: NativeDeadline,
        now: u64,
        operation: &ExecutionToken,
        admission: &Admission,
        original: Option<roundtable::table::member::TallyPeerRead>,
    ) -> Result<(), BrowserError> {
        let Some(original) = original else {
            return Ok(());
        };

        let began = Instant::now();
        for _ in 0..64 {
            operation.check()?;
            admission.check()?;
            if end.remaining().is_err() {
                break;
            }
            let at = now.saturating_add(began.elapsed().as_secs());
            let mut state = self.state_guarded(end, "peer read owner is busy", operation)?;
            let permit = operation.begin()?;
            admission.check()?;
            if state.protocol_storage_pending() || state.wallet_open.pending() {
                break;
            }
            state.execution_now = at;
            if !state
                .member
                .poll_tally_peer_read_exact(&original, at)
                .map_err(core_error)?
            {
                break;
            }
            state.capture_tally_storage(operation);
            state.poll_tally_worker(&self.inner)?;
            if state.protocol_storage_pending() {
                break;
            }
            // Release Member and the invocation permit while waiting for the
            // existing actor. Other tables, commands and receipts can proceed.
            drop(permit);
            drop(state);
            let pause = Duration::from_millis(20).min(end.remaining().unwrap_or_default());
            if !pause.is_zero() && crate::wallet::wait::pause(pause).is_err() {
                break;
            }
        }
        Ok(())
    }
}

impl Context {
    pub(super) fn refresh_chain_logged(
        &self,
        electrum_endpoint: String,
        current_time_seconds: u64,
        captured: Option<&crate::wallet::network_runtime::ExecutionToken>,
        parent: &developer_log::DeveloperLogContext,
        until: Option<NativeDeadline>,
        review_requested: bool,
    ) -> Result<BrowserTableSnapshot, BrowserError> {
        let operation_started = Instant::now();
        let bounded = |end: NativeDeadline| until.map_or(end, |until| until.intersect(end));
        let log = parent
            .operation("chain.refresh")
            .with_endpoint(&electrum_endpoint);
        bitcoin_event(
            &log,
            "chain.refresh",
            "started",
            None,
            "Refreshing Bitcoin proposal evidence",
            || serde_json::json!({"endpoint": electrum_endpoint}),
        );
        let mut step = "acquire_owner";
        let result = (|| {
            let token = captured
                .cloned()
                .map(Ok)
                .unwrap_or_else(|| self.execution.capture())?;
            crate::wallet::validate_electrum_endpoint(&electrum_endpoint)?;

            let selected_review;
            let (
                wallet,
                evidence,
                owed_requests,
                requests,
                request_sequences,
                more_requests,
                previous,
                acquisition,
            ) = {
                let mut state = self.chain_state(until, Some(&token))?;
                state.execution_now = current_time_seconds;
                if !state.poll_storage_completion(&self.inner)? {
                    return state.execution_snapshot();
                }
                // A chain poll must not repeatedly supersede an in-flight
                // wallet scan. Its current turn is bounded by the scan's
                // original owner, route and deadline; no lock spans network I/O.
                if state
                    .wallet_scan_turn
                    .upgrade()
                    .is_some_and(|turn| turn.is_current())
                {
                    return Err(BrowserError::Execution {
                        status: crate::wallet::BrowserExecutionStatus::Deferred,
                        details: "current wallet scan owns the acquisition turn".into(),
                    });
                }
                let _prepare = token.begin()?;
                state.ensure_wallet(&self.inner)?;
                let Some(wallet) = state.wallet.clone() else {
                    return state.execution_snapshot();
                };
                let evidence = state.evidence.clone();
                state.execution_now = current_time_seconds;
                step = "read_proposals";
                state.maintain_proposal_projection(current_time_seconds)?;
                let page = state
                    .member
                    .proposal_page(&roundtable::store::proposals::MotionPageRequest {
                        after_sequence: state.chain_scan_cursor,
                        limit: 32,
                        ..Default::default()
                    })
                    .map_err(core_error)?;
                // P7: payments that owe this device signing or broadcast work
                // are checked first on every pass. History follows with what
                // remains of the budget, so a long history never delays them.
                let mut owed = state.member.signing_owed_payments().map_err(core_error)?;
                owed.extend(
                    state
                        .member
                        .proposal_page_at(&roundtable::store::proposals::MotionPageRequest {
                            after_sequence: 0,
                            limit: 32,
                            filter: roundtable::store::proposals::MotionFilter::DispatchReady,
                            search: None,
                        })
                        .map_err(core_error)?
                        .items
                        .iter()
                        .map(|row| row.txid),
                );
                owed.sort_unstable();
                owed.dedup();
                owed.truncate(32);
                let history = page
                    .items
                    .iter()
                    .filter(|row| owed.binary_search(&row.txid).is_err())
                    .collect::<Vec<_>>();
                let request_sequences = history
                    .iter()
                    .map(|row| row.first_seen_sequence)
                    .collect::<Vec<_>>();
                let more_requests = page.next_sequence.is_some();
                let request = |row: &roundtable::store::proposals::MotionSummary| {
                    let inputs = state
                        .member
                        .proposal_inputs(&row.txid)
                        .map_err(core_error)?;
                    Ok(roundtable::table::member::MotionState {
                        header: roundtable::motion::header::Header {
                            txid: row.txid,
                            memo: String::new(),
                            proposer_slot: row.proposer_slot.unwrap_or(0),
                            replaces: None,
                        },
                        signed_by_me: row.own_complete,
                        inputs,
                        snapshot: Err(roundtable::table::member::SpendError::UnknownInput),
                    })
                };
                let mut owed_requests = Vec::new();
                for txid in &owed {
                    if let Some(row) = state.member.proposal_summary(txid).map_err(core_error)? {
                        owed_requests.push(request(&row)?);
                    }
                }
                let requests = history
                    .into_iter()
                    .map(request)
                    .collect::<Result<Vec<_>, BrowserError>>()?;
                state.acquisition_generation = state.acquisition_generation.saturating_add(1);

                {
                    selected_review = state.tally_projection.waiting_review();
                }
                (
                    wallet,
                    evidence,
                    owed_requests,
                    requests,
                    request_sequences,
                    more_requests,
                    state.chain.clone(),
                    state.acquisition_generation,
                )
            };
            step = "sample_backend";
            let network = wallet.network()?;

            let review = review_requested
                && selected_review.is_some()
                && self.visible_execution.capture().is_ok();

            let role = if review {
                crate::wallet::electrum_transport::Role::ReviewEvidence
            } else {
                crate::wallet::electrum_transport::Role::Evidence
            };
            let client = match self.backend_client_for(
                role,
                &electrum_endpoint,
                network,
                bounded(
                    NativeDeadline::after(Duration::from_secs(3))
                        .map_err(|_| crate::wallet::network_runtime::ExecutionError::Deadline)?,
                ),
                &token,
            ) {
                Ok(client) => client,
                Err(error @ BrowserError::Execution { .. }) => return Err(error),
                Err(error) => {
                    record_bitcoin_failure(
                        &log,
                        "backend.connect",
                        None,
                        operation_started,
                        &error,
                    );
                    return self.backend_unavailable(
                        &electrum_endpoint,
                        acquisition,
                        current_time_seconds,
                        &log,
                        until,
                        &token,
                    );
                }
            };
            let missing = evidence.missing();
            let due = self
                .backend
                .lock()
                .map_err(|_| invalid("backend worker is unavailable"))?
                .evidence_due(&missing);
            let parents = fetch_due_parents(&client, &due);
            let parent_memory = client.memory_guard();
            drop(client);
            let mut evidence_changed = false;
            for (outpoint, parent) in parents {
                let _retain = token.begin()?;
                evidence_changed |= retain_verified_parent(&wallet, &outpoint, parent)?.is_some();
            }
            drop(parent_memory);
            let evidence = if evidence_changed {
                LocalWalletView::capture(Some(&wallet))?
            } else {
                evidence
            };
            let phase_deadline = bounded(
                NativeDeadline::after(Duration::from_secs(3))
                    .map_err(|_| crate::wallet::network_runtime::ExecutionError::Deadline)?,
            );
            let client =
                self.backend_client_until(&electrum_endpoint, network, phase_deadline, &token)?;
            let reader = ElectrumChain {
                developer_log: log.clone(),
                client: &client,
                wallet: evidence.clone(),
                deadline: phase_deadline,
                remaining_requests: Cell::new(256),
                input_facts: Default::default(),
            };
            // The SQLite keyset is the sole cursor for changing pages. Advance
            // only through actually attempted history rows, even if the tip
            // changes or a backend request exhausts this turn early. Owed
            // payments are checked first and never move that cursor.
            let (observed, attempted) =
                ObservedChain::acquire_owed_first(&reader, &owed_requests, &requests, previous);
            let transport = client.check();
            let evidence_epoch = client.evidence_epoch();
            drop(reader);

            let review_lease = selected_review
                .filter(|id| {
                    observed.as_ref().is_some_and(|chain| {
                        tally_chain::InputReview::checked_inputs(chain, id, phase_deadline)
                    })
                })
                .map(|id| (id, client));

            token.check()?;
            if let Err(error) = transport {
                // Local admission, lifetime and route invalidation do not
                // establish a remote outage or erase retained display facts.
                if matches!(error, BrowserError::Execution { .. }) {
                    return Err(error);
                }
                return self.backend_unavailable(
                    &electrum_endpoint,
                    acquisition,
                    current_time_seconds,
                    &log,
                    until,
                    &token,
                );
            }
            {
                let mut state = self.chain_state(until, Some(&token))?;
                if state.acquisition_generation == acquisition {
                    state.chain_scan_cursor = next_attempted_page_cursor(
                        state.chain_scan_cursor,
                        &request_sequences,
                        more_requests,
                        attempted,
                    );
                }
            }
            let Some(chain) = observed else {
                return self.backend_unavailable(
                    &electrum_endpoint,
                    acquisition,
                    current_time_seconds,
                    &log,
                    until,
                    &token,
                );
            };
            let wallet_facts = WalletFacts::capture(&wallet)?;
            let backend_became_ready;

            let review_read;
            let candidates = {
                let mut state = self.chain_state(until, Some(&token))?;
                if !state.poll_storage_completion(&self.inner)? {
                    return state.execution_snapshot();
                }
                check_preflight_current(&evidence_epoch, phase_deadline)?;
                let _progress = token.begin()?;
                if state.acquisition_generation != acquisition {
                    return state.execution_snapshot();
                }
                state.evidence = evidence.clone();
                state.wallet_facts = wallet_facts;

                if let Some(tip) = chain.tip {
                    state.member.note_tally_tip_hint(tip);
                }
                state.chain = chain.clone();

                if review_lease
                    .as_ref()
                    .is_some_and(|(id, _)| state.tally_projection.waiting_review() == Some(*id))
                {
                    state.tally_projection.wallet_inputs_observed();
                } else {
                    state.tally_projection.chain_observed();
                }
                backend_became_ready = state.backend_health != BrowserTableBackendHealth::Ready;

                if state.backend_health == BrowserTableBackendHealth::Unavailable {
                    state.tally_projection.backend_recovered();
                }
                state.backend_health = BrowserTableBackendHealth::Ready;
                #[cfg(all(debug_assertions, feature = "owned-network-qualification"))]
                if std::env::var_os("MDK_TALLY_TRACE").is_some() {
                    eprintln!(
                        "Proposal display revision: cause=chain-adoption before={}",
                        state.revision
                    );
                }
                state.revision = state.revision.saturating_add(1);
                state.chain_retry_at = None;
                step = "apply_chain";
                let mut observed = Vec::new();
                for request in owed_requests.iter().chain(&requests) {
                    state
                        .member
                        .observe_proposal_chain(&request.header.txid, &request.inputs, &chain)
                        .map_err(core_error)?;
                    observed.push((
                        request.header.txid,
                        chain.observe_inputs(&request.header.txid, &request.inputs),
                    ));
                }
                state.note_sent_unlisted(observed);
                step = "progress_signing";
                if state.member.musig2_policy().is_some() {
                    let now =
                        current_time_seconds.saturating_add(operation_started.elapsed().as_secs());
                    state
                        .member
                        .progress_signing_pending(&evidence, now)
                        .map_err(core_error)?;
                }

                state.capture_tally_storage(&tally_storage::original_execution(
                    token.clone(),
                    evidence_epoch.clone(),
                    phase_deadline,
                ));
                if state.protocol_storage_pending() {
                    return state.execution_snapshot();
                }

                if state.member.frost_policy().is_some() {
                    let now =
                        current_time_seconds.saturating_add(operation_started.elapsed().as_secs());
                    state
                        .member
                        .progress_signing_pending(&evidence, now)
                        .map_err(core_error)?;
                }

                // Progress can queue raw public storage before returning.
                // Retain this exact chain operation and observation, just as
                // the relay and command paths do; a later poll cannot mint it.
                state.capture_tally_storage(&tally_storage::original_execution(
                    token.clone(),
                    evidence_epoch.clone(),
                    phase_deadline,
                ));
                if state.protocol_storage_pending() {
                    return state.execution_snapshot();
                }
                step = "project_motions";
                state.project_motions(&evidence, &chain)?;

                {
                    review_read = match review_lease {
                        Some((payment, lease)) => tally_chain::InputReview::capture(
                            &mut state,
                            &self.backend,
                            payment,
                            lease,
                            &electrum_endpoint,
                            phase_deadline,
                        )?,
                        None => None,
                    };
                }
                let page = state
                    .member
                    .proposal_page_at(&roundtable::store::proposals::MotionPageRequest {
                        after_sequence: state.broadcast_cursor,
                        limit: 4,
                        filter: roundtable::store::proposals::MotionFilter::DispatchReady,
                        search: None,
                    })
                    .map_err(core_error)?;
                if page.items.is_empty() {
                    state.broadcast_cursor = 0;
                }
                let more = page.next_sequence.is_some();
                let last = page.items.last().map(|row| row.first_seen_sequence);
                page.items
                    .into_iter()
                    .map(|row| {
                        let next = if Some(row.first_seen_sequence) == last && !more {
                            0
                        } else {
                            row.first_seen_sequence
                        };
                        (row, next)
                    })
                    .collect::<Vec<_>>()
            };

            if let Some(read) = review_read {
                step = "selected_review";
                read.read(self, &token, until)?;
            }
            step = "dispatch";
            if backend_became_ready {
                bitcoin_event(
                    &log,
                    "backend.health",
                    "completed",
                    None,
                    "Bitcoin backend is ready",
                    || serde_json::json!({"state": "ready", "endpoint": electrum_endpoint}),
                );
            }
            let turn_deadline = NativeDeadline::after(Duration::from_secs(10))
                .map_err(|_| invalid("native clock unavailable"))?;
            // Transactions this device's backend accepted in this reading, for its
            // own wallet once every send of the reading is done.
            let mut accepted = Vec::new();
            for (candidate, next) in candidates {
                if turn_deadline.remaining().is_err() {
                    break;
                }
                self.chain_state(until, Some(&token))?.broadcast_cursor = next;
                if !candidate.quorum_complete {
                    continue;
                }
                let txid = candidate.txid;
                let review = {
                    let state = self.chain_state(until, Some(&token))?;
                    match state.member.review_motion(&evidence, &txid) {
                        Ok(review) => review,
                        Err(roundtable::table::member::SpendError::UnknownInput) => continue,
                        // One payment's failure never withholds another
                        // payment's broadcast; store failures still stop.
                        Err(error) if error.payment_scoped() => {
                            bitcoin_event(
                                &log,
                                "broadcast.review",
                                "failed",
                                Some(&txid.to_string()),
                                "This payment could not be reviewed for broadcast; others continue",
                                || serde_json::json!({"txid": txid.to_string(), "error": format!("{error:?}")}),
                            );
                            continue;
                        }
                        Err(error) => return Err(core_error(error)),
                    }
                };
                let phase_deadline = bounded(
                    NativeDeadline::after(Duration::from_secs(3))
                        .map_err(|_| crate::wallet::network_runtime::ExecutionError::Deadline)?,
                );
                let client =
                    self.backend_client_until(&electrum_endpoint, network, phase_deadline, &token)?;
                let preflight = ElectrumChain {
                    developer_log: log.clone(),
                    client: &client,
                    wallet: evidence.clone(),
                    deadline: phase_deadline,
                    remaining_requests: Cell::new(256),
                    input_facts: Default::default(),
                };
                let Some(fresh) = ObservedChain::for_submission(&preflight, &review) else {
                    continue;
                };
                let handoff = {
                    let mut state = self
                        .try_state("broadcast state is busy; fresh preflight must be reacquired")?;
                    state.require_synced_spend_view(&token)?;
                    client.check()?;
                    let _dispatch = token.begin()?;
                    let evidence = state.evidence.clone();
                    state.chain.merge_display(&fresh);
                    let now =
                        current_time_seconds.saturating_add(operation_started.elapsed().as_secs());

                    let handoff = state
                        .member
                        .begin_broadcast_dispatch(&evidence, &fresh, &txid, now)
                        .map_err(core_error)?;
                    if handoff.is_some() {
                        state.chain.invalidate_inputs(review.inputs());
                    }
                    handoff
                };
                // The core returns an owned, already-armed handoff. Send outside
                // the state lock, then reacquire it only to record the result.
                if let Some(handoff) = handoff {
                    let ordinal = handoff.attempt_ordinal();
                    let (sent, own_record) = handoff.send_for_own_records(&preflight);
                    // Sending has an independent completion obligation. Record
                    // its exact outcome on the original Member even after stop.
                    self.complete_broadcast_result(&txid, ordinal, sent)?;
                    accepted.extend(own_record);
                }
            }
            // After every send of this reading, so listing never delays another
            // payment's check or send.
            if !accepted.is_empty() {
                self.list_own_broadcasts(&wallet, accepted, &token, &log);
            }
            step = "project_status";
            let snapshot = self
                .chain_state(until, Some(&token))?
                .execution_snapshot()?;
            log.observe_state(&snapshot);
            Ok(snapshot)
        })();
        match &result {
            Ok(snapshot) => {
                let ready = snapshot.backend_health == BrowserTableBackendHealth::Ready;
                bitcoin_event(
                    &log,
                    "chain.refresh",
                    if ready { "completed" } else { "unknown" },
                    None,
                    if ready {
                        "Bitcoin proposal evidence refresh completed"
                    } else {
                        "Bitcoin proposal evidence is unavailable"
                    },
                    || serde_json::json!({"elapsed_ms": elapsed_millis(operation_started), "backend_ready": ready}),
                );
            }
            Err(error) => {
                let mut fields = bitcoin_failure_fields(error);
                fields["chain_step"] = serde_json::json!(step);
                record_bitcoin_failure_fields(
                    &log,
                    "chain.refresh",
                    None,
                    operation_started,
                    fields,
                )
            }
        }
        result
    }
    pub(super) fn backend_client_until(
        &self,
        endpoint: &str,
        network: BrowserNetwork,
        deadline: NativeDeadline,
        token: &crate::wallet::network_runtime::ExecutionToken,
    ) -> Result<crate::wallet::electrum_transport::ElectrumLease, BrowserError> {
        self.backend_client_for(
            crate::wallet::electrum_transport::Role::Evidence,
            endpoint,
            network,
            deadline,
            token,
        )
    }

    fn backend_client_for(
        &self,
        role: crate::wallet::electrum_transport::Role,
        endpoint: &str,
        network: BrowserNetwork,
        deadline: NativeDeadline,
        token: &crate::wallet::network_runtime::ExecutionToken,
    ) -> Result<crate::wallet::electrum_transport::ElectrumLease, BrowserError> {
        {
            crate::wallet::validate_electrum_endpoint(endpoint)?;
            let mut backend = self
                .backend
                .lock()
                .map_err(|_| invalid("backend worker is unavailable"))?;
            if backend
                .tally_endpoint
                .as_ref()
                .is_none_or(|(old, url)| *old != network || url != endpoint)
            {
                backend.tally_endpoint = Some((network, endpoint.to_owned()));
                backend.tally_retry_at = None;
            }
        }
        crate::wallet::electrum_transport::ElectrumLease::acquire(
            endpoint, network, role, token, deadline, true,
        )
    }

    fn backend_unavailable(
        &self,
        endpoint: &str,
        acquisition: u64,
        now: u64,
        log: &developer_log::DeveloperLogContext,
        until: Option<NativeDeadline>,
        token: &ExecutionToken,
    ) -> Result<BrowserTableSnapshot, BrowserError> {
        {
            let mut state = self.chain_state(until, Some(token))?;
            if state.acquisition_generation != acquisition {
                return state.execution_snapshot();
            }
        }
        // The lease observes fatal failures even when evidence becomes Unknown.
        let _ = endpoint;
        let mut state = self.chain_state(until, Some(token))?;
        if state.acquisition_generation != acquisition {
            return state.execution_snapshot();
        }
        let changed = state.backend_health != BrowserTableBackendHealth::Unavailable;
        state.backend_health = BrowserTableBackendHealth::Unavailable;
        state.chain_retry_at = Some(now.saturating_add(3));
        state.chain = ObservedChain::default();
        state.revision = state.revision.saturating_add(1);
        if state.protocol_storage_pending() {
            return state.execution_snapshot();
        }
        let evidence = state.evidence.clone();
        let snapshot = state
            .project_motions(&evidence, &ColdChain)
            .and_then(|()| state.execution_snapshot());
        drop(state);
        if changed {
            bitcoin_event(
                &log,
                "backend.health",
                "failed",
                None,
                "Bitcoin backend is unavailable",
                || serde_json::json!({"state": "unavailable", "endpoint": endpoint, "retry_at_unix": now.saturating_add(3)}),
            );
        }
        snapshot
    }

    fn try_state(&self, busy: &str) -> Result<MutexGuard<'_, SessionState>, BrowserError> {
        try_state(&self.inner, busy)
    }
    pub(super) fn lock(&self) -> Result<MutexGuard<'_, SessionState>, BrowserError> {
        self.inner
            .lock()
            .map_err(|_| BrowserError::internal("RoundTable session is unavailable"))
    }
    fn state_within(
        &self,
        until: NativeDeadline,
        busy: &str,
    ) -> Result<MutexGuard<'_, SessionState>, BrowserError> {
        state_within(&self.inner, until, busy)
    }
    pub(super) fn chain_state(
        &self,
        until: Option<NativeDeadline>,
        token: Option<&ExecutionToken>,
    ) -> Result<MutexGuard<'_, SessionState>, BrowserError> {
        match (until, token) {
            (Some(end), Some(token)) => {
                self.state_guarded(end, "chain delivery owner is busy", token)
            }
            (Some(end), None) => self.state_within(end, "chain delivery owner is busy"),
            (None, _) => self.lock(),
        }
    }
    fn state_guarded(
        &self,
        end: NativeDeadline,
        busy: &str,
        token: &ExecutionToken,
    ) -> Result<MutexGuard<'_, SessionState>, BrowserError> {
        loop {
            token.check()?;
            if end.remaining().is_err() {
                return Err(crate::wallet::network_runtime::ExecutionError::Deadline.into());
            }
            match try_state(&self.inner, busy) {
                Err(BrowserError::Execution {
                    status: crate::wallet::BrowserExecutionStatus::Deferred,
                    ..
                }) => crate::wallet::wait::pause(
                    Duration::from_millis(5).min(end.remaining().unwrap_or_default()),
                )?,
                result => {
                    token.check()?;
                    return result;
                }
            }
        }
    }
}
pub(super) fn try_state<'a>(
    inner: &'a Mutex<SessionState>,
    busy: &str,
) -> Result<MutexGuard<'a, SessionState>, BrowserError> {
    inner.try_lock().map_err(|error| match error {
        std::sync::TryLockError::WouldBlock => BrowserError::Execution {
            status: crate::wallet::BrowserExecutionStatus::Deferred,
            details: busy.into(),
        },
        std::sync::TryLockError::Poisoned(_) => {
            BrowserError::internal("RoundTable session is unavailable")
        }
    })
}

/// Wait for a busy session only until the caller's own deadline. A busy
/// moment must not silently skip bounded work such as an approval's
/// in-action delivery; past the deadline the result is still "busy".
pub(super) fn state_within<'a>(
    inner: &'a Mutex<SessionState>,
    until: NativeDeadline,
    busy: &str,
) -> Result<MutexGuard<'a, SessionState>, BrowserError> {
    loop {
        let result = try_state(inner, busy);
        let deferred = matches!(
            &result,
            Err(BrowserError::Execution {
                status: crate::wallet::BrowserExecutionStatus::Deferred,
                ..
            })
        );
        // Still busy past the deadline, or in a browser at once.
        if !deferred
            || until.remaining().is_err()
            || crate::wallet::wait::pause(
                Duration::from_millis(5).min(until.remaining().unwrap_or_default()),
            )
            .is_err()
        {
            return result;
        }
    }
}

/// Each signing attempt's beginning and ending, with the steps it reached and
/// their times, in the developer log (`TallyAttemptRecord`). A measurement:
/// it shows where an attempt's thirty seconds went and how it was lost.

fn log_signing_attempts(
    log: &developer_log::DeveloperLogContext,
    kind: BrowserTableWalletKind,
    attempts: Vec<roundtable::table::member::TallyAttemptRecord>,
) {
    let operation = match kind {
        BrowserTableWalletKind::Frost => "frost.attempt",
        _ => "musig2.attempt",
    };
    for attempt in attempts {
        let last = attempt.steps.last().map_or("start", |(step, _)| *step);
        let status = if !attempt.ended {
            "pending"
        } else if attempt.ending == "finished" {
            "completed"
        } else {
            // Not "failed": the log folds repeated failures into one summary, and
            // each lost attempt's own step and cause are the point of this record.
            "observed"
        };
        // The developer log keeps closed words and numbers only
        // (`diagnostic/privacy.rs`), so everything here is one or the other.
        let summary = format!("{operation}.{status}");
        bitcoin_event(log, operation, status, None, &summary, || {
            let mut fields = serde_json::json!({
                "txid": attempt.txid.to_string(),
                "session_proposer_seat": u32::from(attempt.proposer) + 1,
                "elapsed_ms": attempt.elapsed_ms,
                "limit_ms": attempt.limit_ms,
                "components_saved": attempt.components,
                "attempt_step": last,
            });
            if !attempt.steps.is_empty() {
                fields["attempt_steps"] = serde_json::json!(attempt
                    .steps
                    .iter()
                    .map(|(step, at)| format!("{step}@{at}"))
                    .collect::<Vec<_>>()
                    .join(" "));
            }
            if !attempt.exchange_failure.is_empty() {
                fields["attempt_exchange_failure"] = serde_json::json!(attempt.exchange_failure);
            }
            if attempt.ended {
                fields["attempt_ending"] = serde_json::json!(attempt.ending);
            }
            if let Some(error) = &attempt.error {
                fields["error_category"] = serde_json::json!(if error.starts_with("Store") {
                    "storage"
                } else if error.starts_with("Signing") {
                    "signing"
                } else {
                    "protocol"
                });
            }
            fields
        });
    }
}
