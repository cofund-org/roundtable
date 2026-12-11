//! One owned courier batch and its original Member turn tail. Extraction keeps
//! the serialized behavior; host dispatch must retain this value before yielding.
use super::*;
use crate::elapsed::Deadline as NativeDeadline;
use crate::socket::courier::Progress;

/// One receive tail's optional-work allowance. Refusal is sticky across all
/// stages, including repair; it never cancels already-owed receive accounting.
pub(super) struct Budget {
    deadline: Option<NativeDeadline>,
    refused: bool,
    #[cfg(test)]
    check: Option<Box<dyn FnMut(NativeDeadline) -> bool>>,
}
impl Budget {
    pub(super) fn new(deadline: Option<NativeDeadline>) -> Self {
        Self {
            deadline,
            refused: false,
            #[cfg(test)]
            check: None,
        }
    }
    pub(super) fn permits_work(&mut self) -> bool {
        if self.refused {
            return false;
        }
        if let Some(end) = self.deadline {
            #[cfg(test)]
            let live = match &mut self.check {
                Some(check) => check(end),
                None => end.remaining().is_ok(),
            };
            #[cfg(not(test))]
            let live = end.remaining().is_ok();
            self.refused = !live;
        }
        !self.refused
    }
    #[cfg(test)]
    pub(super) fn with_check(
        deadline: NativeDeadline,
        check: impl FnMut(NativeDeadline) -> bool + 'static,
    ) -> Self {
        let mut budget = Self::new(Some(deadline));
        budget.check = Some(Box::new(check));
        budget
    }
}

pub(super) enum ReceiveMode {
    Full,
    DeliveryRead {
        observation: u64,
    },
}

/// Own the complete, once-delivered Progress before processing recovery candidates
/// or admitting/decrypting any message. No Clone or replay constructor is exposed.
pub(super) struct ReceiveTurn {
    pub(super) progress: Progress,
    pub(super) now: u64,
    pub(super) deadline: Option<NativeDeadline>,
    pub(super) turn_started: crate::elapsed::Instant,
    pub(super) mode: ReceiveMode,
}

impl Member {
    pub(super) fn receive_turn(
        &mut self,
        wallet: &impl WalletView,
        turn: ReceiveTurn,
         execution: Option<(
            &mut crate::store::TallyIntakeExecution,
            &dyn crate::store::TallyStorageAdmission,
        )>,
    ) -> Result<Drive, DriveError> {
        let mut budget = Budget::new(turn.deadline);
        self.receive_turn_with_budget(
            wallet,
            turn,
            &mut budget,
            execution,
        )
    }
    pub(super) fn receive_turn_with_budget(
        &mut self,
        wallet: &impl WalletView,
        turn: ReceiveTurn,
        budget: &mut Budget,
         mut execution: Option<(
            &mut crate::store::TallyIntakeExecution,
            &dyn crate::store::TallyStorageAdmission,
        )>,
    ) -> Result<Drive, DriveError> {
        let ReceiveTurn {
            mut progress,
            now,
            mode,
            ..
        } = turn;
        let full_turn = matches!(mode, ReceiveMode::Full);
        let mut delivery_read_serviced = false;
        if self.receive_retry_at.is_some() {
            // The table pump commits its cursor with F3, so withholding only
            // courier confirmation below would already be too late.
            progress.proposed_cursor = None;
        }
        Cut::AfterPublishBeforeAck.reached();
        let mut cursor = progress.proposed_cursor;
        let cooperative_yield = progress.budget_exhausted;
        let mut drive = Drive {
            pending_capacity: 0,
            arrivals: 0,
            published: 0,
            relays_down: progress.relays_down,
            relays_refused: progress.relays_refused,
            cooperative_yield,
            plane: self.plane,
        };
        self.last_down = progress.relays_down;

        let roster: Vec<_> = self
            .joins
            .iter()
            .map(|(slot, (author, _))| (*slot, *author))
            .collect();
        let negotiated = self.negotiated_configuration();
        self.ensure_p2mr_store()?;
        // Relays' acknowledgements of the P2MR database's own wraps, kept so a relay that
        // took one is not sent it again.
        let p2mr_acknowledged = if self.p2mr.store_ref().is_some() {
            progress.acknowledged.clone()
        } else {
            Vec::new()
        };
        let repair = self.tally.as_mut().and_then(|t| t.repair.active.as_mut());
        let turn = {
            use crate::table::pump::absorb_with_tally_repair as apply;
            apply(
                &mut self.ledger,
                &Absorbing {
                    negotiated: negotiated.as_ref(),
                    relay_list_hash: Some(self.relay_list_hash),
                    relay_count: self.relays.len() as u8,
                    context: Some(&self.context),
                    my_slot: Some(self.identity.my_slot),
                    own_account: Some(self.account.cosigner().account_xpub()),
                    stream: &self.stream,
                    wallet_id: &self.identity.wallet_id,
                    plane: self.plane,
                    policy: self.operating_policy.as_ref(),

                    wallet,
                    roster: &roster,
                    p2mr: self.p2mr.store_ref(),
                },
                progress,
                repair,
                execution
                    .as_mut()
                    .map(|(execution, admission)| (&mut **execution, *admission)),
            )?
        };
        self.courier
            .recovery_committed(&turn.recovery, &turn.handled);
        drive.published = turn.published.len();
        self.p2mr_published(&p2mr_acknowledged, &turn.published)?;
        if turn.p2mr_arrivals > 0 {
            // A device record may have changed a member's key.
            self.p2mr_refresh_table()?;
        }
        drive.pending_capacity = turn.refused.pending_capacity;
        if let Some(retry_at) = turn.retries.pending_at(turn.budget_deferred) {
            self.receive_retry_at.get_or_insert(retry_at);
        }
        // Table-plane proposals and signatures must invalidate projections just
        // as formation messages do; otherwise callers wait for an unrelated poll.
        drive.arrivals = turn.motions.len() + turn.lifecycle_arrivals;
        if self.plane == Plane::Table {
            cursor = turn.committed_cursor;
        }
        if self.receive_retry_at.is_some() {
            cursor = None;
        }

        if full_turn
            && self.plane == Plane::Table
            && self.fixed_scheme().is_ok()
            && budget.permits_work()
            && self.tally.is_none()
            && !self.fixed_receive_inbox(wallet, now)?
        {
            drive.cooperative_yield = true;
        }
        if full_turn && self.plane == Plane::Table && budget.permits_work() {
            if let Err(SpendError::Store(error)) = self.progress_signing_activation(now) {
                if error != LedgerError::Capacity {
                    return Err(DriveError::Ledger(error));
                }
            }
            let delivery = self.progress_signing_delivery(now);
            {
                delivery_read_serviced = matches!(&delivery, Ok(true));
            }
            if let Err(SpendError::Store(error)) = delivery {
                if error != LedgerError::Capacity {
                    return Err(DriveError::Ledger(error));
                }
            }
        }
        if full_turn && self.plane == Plane::Table {
            if let Err(SpendError::Store(error)) =
                self.tally_repair_turn_with_budget(wallet, now, budget)
            {
                if error != LedgerError::Capacity {
                    return Err(DriveError::Ledger(error));
                }
            }
        }
        if self.plane == Plane::Table {
            for (relay, state) in self.ledger.maintenance_gates()? {
                if matches!(state, crate::socket::outbox::PublicationState::Pending {not_before,..} if not_before <= now)
                {
                    continue;
                }
                self.courier
                    .apply_maintenance_gate(relay, state)
                    .map_err(|_| LedgerError::Io)?;
            }
        }
        confirm_cursor(&mut self.courier, cursor);
        if let ReceiveMode::DeliveryRead { observation } = mode {
            // F3, recovery and page/cursor receipts are now accounted. Public
            // polling cannot activate work, reduce signing, refill supply or
            // award Checked. The normal turn validates the exact outgoing set.
            if self.courier.observation_progress(observation).is_some() {
                self.courier.observation_processed();
            }
            return Ok(drive);
        }
        if self.plane == Plane::Table && self.fixed_scheme().is_ok() && budget.permits_work() {
            // All received events, cursor and recovery-page acknowledgements
            // are accounted before storage admission can fence the ledger.
            if self.tally.is_some() {
                // Inbox evidence may now retain a revision and dispatch writes.
                // Courier pages/cursor are accounted above before that fence.
                if !self.fixed_receive_inbox(wallet, now)? {
                    drive.cooperative_yield = true;
                    return Ok(drive);
                }
                // Finish the foreground public cut before starting speculative
                // refill. Retain this priority on the turn that records Checked,
                // but not on later turns. Existing private/supply continuations
                // still own their work, including any storage refusal.
                if !self.tally_payment_continuation_pending()
                    && !self
                        .tally
                        .as_ref()
                        .is_some_and(tally::State::supply_local_pending)
                {
                    let read_pending = if delivery_read_serviced {
                        true
                    } else {
                        match self.tally_delivery_read_pending(now) {
                            Ok(pending) => pending,
                            Err(SpendError::Store(error)) => {
                                return Err(DriveError::Ledger(error));
                            }
                            Err(_) => false,
                        }
                    };
                    if read_pending {
                        drive.cooperative_yield = true;
                        return Ok(drive);
                    }
                }
                if let Err(SpendError::Store(error)) = self.tally_prime_supply(
                    now,
                    execution
                        .as_mut()
                        .map(|(execution, admission)| (&mut **execution, *admission)),
                ) {
                    // A failed/expired storage stage ends this original turn;
                    // it cannot be ignored before further signing progress.
                    return Err(DriveError::Ledger(error));
                }
                if self.storage_pending()
                    || self
                        .tally
                        .as_ref()
                        .is_some_and(tally::State::supply_read_pending)
                {
                    drive.cooperative_yield = true;
                    return Ok(drive);
                }
            }
            if let Err(SpendError::Store(error)) = self.fixed_progress_pending(wallet, now) {
                if error != LedgerError::Capacity {
                    return Err(DriveError::Ledger(error));
                }
            }
            drive.cooperative_yield |= self.storage_pending();
        }
        drive.cooperative_yield |= budget.refused;
        Ok(drive)
    }
    fn fixed_receive_inbox(
        &mut self,
        wallet: &impl WalletView,
        now: u64,
    ) -> Result<bool, DriveError> {
        match self.fixed_progress_inbox(wallet, now) {
            Ok(false) => return Ok(false),
            Err(SpendError::Store(error)) => return Err(DriveError::Ledger(error)),
            _ => {}
        }
        if let Err(SpendError::Store(LedgerError::ReopenRequired)) =
            self.fixed_repair_completed(wallet, now)
        {
            return Err(DriveError::Ledger(LedgerError::ReopenRequired));
        }
        match self.fixed_promote_ready_offers(self.fixed_offer_after) {
            Ok(Some(author)) => self.fixed_offer_after = author,
            Ok(None) => {}
            Err(SpendError::Store(error)) => return Err(DriveError::Ledger(error)),
            Err(_) => {}
        }
        Ok(true)
    }
}

#[expect(
    clippy::large_enum_variant,
    reason = "A Member owns at most one receive turn; completion replaces it without introducing an allocation."
)]
pub(super) enum Job {
    Queued(ReceiveTurn),
    Finished(Result<Drive, DriveError>),
}
impl Member {
    pub(super) fn queue_receive(&mut self, mut turn: ReceiveTurn) -> Drive {
        assert!(self.receive_job.is_none(), "one original receive turn");
        turn.deadline.get_or_insert(
            NativeDeadline::from_start(turn.turn_started, Duration::from_secs(5))
                .unwrap_or_else(|_| NativeDeadline::expired()),
        );
        let drive = Drive {
            pending_capacity: 0,
            arrivals: 0,
            published: 0,
            relays_down: turn.progress.relays_down,
            relays_refused: turn.progress.relays_refused,
            cooperative_yield: true,
            plane: self.plane,
        };
        self.receive_job = Some(Job::Queued(turn));
        drive
    }
    /// Original queued receive deadline, without storage reads or renewal.
    /// The host also applies its captured execution token's earlier deadline.
    pub fn tally_receive_deadline(&self) -> Option<NativeDeadline> {
        match self.receive_job.as_ref()? {
            Job::Queued(turn) => Some(
                turn.deadline.unwrap_or(
                    NativeDeadline::from_start(turn.turn_started, Duration::from_secs(5))
                        .unwrap_or_else(|_| NativeDeadline::expired()),
                ),
            ),
            Job::Finished(_) => None,
        }
    }
    /// Refuse a queued, never-dispatched turn without replay or storage I/O.
    /// An executing worker owns `&mut Member`, so it cannot race this method.
    pub fn refuse_tally_receive(&mut self, error: LedgerError) {
        if matches!(self.receive_job, Some(Job::Queued(_))) {
            if let Some(receipts) = &self.receive_receipts {
                receipts.stop();
            }
            self.receive_job = Some(Job::Finished(Err(DriveError::Ledger(error))));
        }
    }
    /// Install independent retention before dispatch, while still holding the
    /// original session. Receipt storage is never a replacement writer lease.
    pub fn retain_tally_receive_execution(
        &mut self,
        execution: &crate::store::TallyIntakeExecution,
    ) -> Result<(), LedgerError> {
        if !matches!(self.receive_job, Some(Job::Queued(_)))
            || self.receive_receipts.is_some()
            || self
                .runtime_scope()
                .map_err(|_| LedgerError::ContextMismatch)?
                != execution.operation().scope()
        {
            return Err(LedgerError::ContextMismatch);
        }
        self.receive_receipts = Some(execution.receipts());
        Ok(())
    }
    /// Run only on the reserved worker holding this original Member and native
    /// admission. The whole batch and turn tail execute once. Pollers must use
    /// their retained snapshot/try-lock while that worker holds the session.
    pub fn run_tally_receive(
        &mut self,
        wallet: &impl WalletView,
        mut execution: crate::store::TallyIntakeExecution,
        admission: &dyn crate::store::TallyStorageAdmission,
    ) {
        if !matches!(self.receive_job, Some(Job::Queued(_))) {
            return;
        }
        let Some(Job::Queued(turn)) = self.receive_job.take() else {
            unreachable!()
        };
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if self
                .receive_receipts
                .as_ref()
                .is_none_or(|retained| !retained.same_execution(&execution.receipts()))
                || self
                    .runtime_scope()
                    .map_err(|_| LedgerError::ContextMismatch)?
                    != execution.operation().scope()
            {
                return Err(DriveError::Ledger(LedgerError::ContextMismatch));
            }
            let mut turn = Some(turn);
            let mut result = None;
            admission.invoke(&mut || {
                result = Some(self.receive_turn(
                    wallet,
                    turn.take().expect("native admission invokes once"),
                    Some((&mut execution, admission)),
                ));
            })?;
            result.ok_or(DriveError::Ledger(LedgerError::ContextMismatch))?
        }));
        match result {
            Ok(result) => self.receive_job = Some(Job::Finished(result)),
            Err(panic) => {
                self.ledger.require_reopen();
                self.receive_job = Some(Job::Finished(Err(DriveError::Ledger(
                    LedgerError::ReopenRequired,
                ))));
                std::panic::resume_unwind(panic);
            }
        }
    }
    /// Metadata-only confirmation that raw receive and its receipts have drained
    /// and the original store has no outstanding or uncertain duty. This grants
    /// no relay, chain or signing authority and never renews an old operation.
    #[must_use]
    pub fn tally_receive_drained(&self) -> bool {
        self.receive_job.is_none()
            && self.receive_receipts.is_none()
            && self.ensure_usable().is_ok()
    }

    /// Adopt only the completed original turn's result. This performs no I/O,
    /// creates no authority and cannot dispatch or replay a queued batch.
    pub fn take_tally_receive_result(&mut self) -> Option<Result<Drive, DriveError>> {
        if !matches!(self.receive_job, Some(Job::Finished(_))) {
            return None;
        }
        let Some(Job::Finished(result)) = self.receive_job.take() else {
            unreachable!()
        };
        // Retain uncertain readback through explicit retirement/reopen. Known
        // terminal projections need no new write or private continuation.
        if self
            .receive_receipts
            .as_ref()
            .is_some_and(|receipts| receipts.accounted())
        {
            self.receive_receipts = None;
        }
        Some(result)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Member {
    /// Exercise the native dispatcher with an explicitly supplied disposable
    /// receive batch. Does not enable Tally or grant live signing authority.
    pub fn queue_tally_receive_for_test(
        &mut self,
        progress: Progress,
        now: u64,
        end: NativeDeadline,
    ) -> Result<Drive, LedgerError> {
        self.ensure_usable()?;
        if self.plane != Plane::Table {
            return Err(LedgerError::ContextMismatch);
        }
        Ok(self.queue_receive(ReceiveTurn {
            progress,
            now,
            deadline: Some(end),
            turn_started: crate::elapsed::Instant::now().unwrap(),
            mode: ReceiveMode::Full,
        }))
    }
}
