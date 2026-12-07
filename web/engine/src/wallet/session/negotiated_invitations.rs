//! Canonical invitation observation and durable memberless refusal delivery.
use super::*;
impl ReviewState {
    pub(super) fn set_negotiated_refusal(&mut self, proof: RefusalEvidence, durable: bool) {
        self.snapshot.canceled_seat = Some(u32::from(proof.seat()) + 1);
        self.snapshot.cancellation_id = Some(hex(&proof.id()));
        self.snapshot.status = BrowserTableInvitationStatus::Canceled;
        self.snapshot.durable = durable;
        self.negotiated_refusal = Some(proof);
        self.negotiated_observer = None;
        self.observer_generation = self.observer_generation.saturating_add(1);
        self.observing = false;
    }
}
impl BrowserTableInvitationReview {
    pub(super) fn observe_negotiated(
        &self,
        now: u64,
        execution: &crate::wallet::network_runtime::ExecutionToken,
        authority: roundtable::socket::hub::Authority,
        target: Option<(u64, u64)>,
    ) -> Result<BrowserTableInvitationSnapshot, BrowserError> {
        let started = roundtable::elapsed::Instant::now()
            .map_err(|_| crate::wallet::network_runtime::ExecutionError::Deadline)?;
        let _log_scope = self.developer_log().nostr_scope();
        let (mut observer, generation, episode, requested, bound, _invocation) = {
            let mut state = self.try_review()?;
            state.require_open()?;
            if state.observing || state.negotiated_refusal.is_some() {
                return state.project();
            }
            let invocation = execution.begin()?;
            let Some((episode, requested, budget)) = self.check_turn(target)? else {
                return state.project();
            };
            let bound = roundtable::elapsed::Deadline::from_start(started, budget)
                .map_err(|_| crate::wallet::network_runtime::ExecutionError::Deadline)?;
            let bound = execution
                .deadline()
                .map_or(bound, |end| bound.intersect(end));
            let invitation = state
                .invitation
                .as_ref()
                .map(Invitation::negotiated)
                .ok_or_else(|| invalid("invitation review is unavailable"))?
                .clone();
            let observer = state
                .negotiated_observer
                .take()
                .map(Ok)
                .unwrap_or_else(|| InvitationObserver::new(&invitation, now))
                .map_err(core_error)?;
            state.observing = true;
            (
                observer,
                state.observer_generation,
                episode,
                requested,
                bound,
                invocation,
            )
        };
        observer.set_transport_authority(authority);
        observer.begin_check(episode, requested);

        let progress = observer.poll_until(now, bound);
        let mut state = self.lock()?;
        if state.observer_generation == generation {
            state.observing = false;
        }
        if state.invitation.is_some() {
            if let Ok(progress) = &progress {
                if let Some(proof) = progress.refusals.first() {
                    if state.negotiated_refusal.is_none() {
                        state.set_negotiated_refusal(proof.clone(), false);
                    }
                    return state.project();
                }
            }
        }
        if state.observer_generation != generation {
            return state.project();
        }
        state.require_open()?;
        match progress {
            Ok(progress) => {
                if execution.is_current() {
                    self.check_progress(
                        episode,
                        observer.check_complete(episode),
                        progress.unavailable,
                        now,
                    )?;
                }
                state.negotiated_observer = Some(observer);
            }
            Err(error) => {
                use roundtable::table::negotiation::Error;
                let reason = match error {
                    Error::Bounds => BrowserTableInvitationCheckReason::LocalLimited,
                    Error::Storage | Error::Decision => {
                        BrowserTableInvitationCheckReason::ReopenRequired
                    }
                    _ => BrowserTableInvitationCheckReason::ObservationFailed,
                };
                self.check_failure(episode, reason)?;
            }
        }
        execution.check()?;
        state.project()
    }
}
impl DecisionState {
    pub(super) fn context_owner(&self, context: &Context) -> String {
        record_name_for(&self.store, context, 0, true)
    }
    pub(super) fn has_decision_context(&self, context: &Context) -> bool {
        self.records
            .iter()
            .any(|(id, r)| id.starts_with("d-") && &r.context == context)
    }
    pub(super) fn preflight_owner(
        &self,
        context: &Context,
        will_have_decision: bool,
    ) -> Result<(), BrowserError> {
        if self.records.contains_key(&self.context_owner(context)) {
            return Ok(());
        }
        let owners = self
            .records
            .iter()
            .filter(|(id, _)| id.starts_with("o-"))
            .count();
        let pure = self
            .records
            .iter()
            .filter(|(id, r)| id.starts_with("o-") && !self.has_decision_context(&r.context))
            .count();
        if owners >= MAX_OWNERS
            || (!will_have_decision
                && !self.has_decision_context(context)
                && pure >= MAX_OBSERVATIONS)
        {
            return Err(invalid("invitation observation capacity is full"));
        }
        Ok(())
    }
    pub(super) fn retire_ineligible_notification_cache(&mut self, now: u64) {
        self.negotiated_owners.retain(|id, _| {
            self.records.get(id).is_some_and(|record| {
                record.owner == 2 && now.max(record.cursor.unwrap_or(0)) < record.window_end
            })
        });
    }

    pub(super) fn next_notification_owner(&self, now: u64) -> Option<String> {
        let eligible = |record: &Record| {
            (record.invitation.is_some() || record.owner == 2)
                && (record.decision == BrowserTableInvitationDecision::Rejected
                    || record.negotiated_refusal.is_some()
                    || record.owner == 2)
                && (record.owner == 0
                    || (record.owner == 2
                        && now.max(record.cursor.unwrap_or(0)) < record.window_end))
        };
        self.records
            .iter()
            .filter(|(_, record)| eligible(record))
            .map(|(id, _)| id)
            .find(|id| **id > self.last_served)
            .or_else(|| {
                self.records
                    .iter()
                    .find(|(_, record)| eligible(record))
                    .map(|(id, _)| id)
            })
            .cloned()
    }

    pub(super) fn reconcile_negotiated_member(
        &mut self,
        member: &mut SessionState,
        now: u64,
    ) -> Result<(), BrowserError> {
        let mut status = member
            .member
            .negotiation_invitation_status(now)
            .map_err(core_error)?
            .ok_or_else(|| invalid("negotiation missing"))?;
        let context = member.member.context().clone();
        if context.network != self.network.roundtable() {
            return Err(invalid("negotiation belongs to another network"));
        }
        let id = self.context_owner(&context);
        if self.drive_in_flight {
            return Err(invalid("notification delivery is still running"));
        }
        if self.records.get(&id).is_some_and(|r| r.owner == 2) {
            return Ok(());
        }
        self.preflight_owner(&context, true)?;
        let proofs = self
            .records
            .values()
            .filter(|r| r.context == context)
            .filter_map(|r| r.negotiated_refusal.clone())
            .collect::<Vec<_>>();
        if !proofs.is_empty() {
            for proof in proofs {
                member
                    .member
                    .retain_negotiated_refusal(&proof, now)
                    .map_err(core_error)?;
            }
            status = member
                .member
                .negotiation_invitation_status(now)
                .map_err(core_error)?
                .ok_or_else(|| invalid("negotiation missing"))?;
        }
        let proof = member
            .member
            .negotiation_refusals()
            .map_err(core_error)?
            .into_iter()
            .next();
        // Only a retired member transfers delivery to this journal. A
        // certified member cannot retire, so its relay wake and wall clock
        // are private to the live participant and never schedule this record.
        let (next_generation, cursor) = if member.member.is_certified() {
            (status.service_deadline, None)
        } else {
            (
                status.next_wake.unwrap_or(status.service_deadline),
                Some(now),
            )
        };
        let record = Record {

            negotiated_refusal: proof,
            context,
            table_name: member.context.name.clone(),
            initial_member_name: member.context.initial_member_name.clone(),
            relays: member.context.relay_sets.clone(),
            slot: status.seat,
            decision: BrowserTableInvitationDecision::Undecided,
            digest: [0; 32],
            invitation: None,



            next_generation,
            window_end: status.service_deadline,




            owner: 1,
            cursor,

        };
        self.save(&id, record)?;
        Ok(())
    }
    pub(super) fn retire_negotiated_member(
        &mut self,
        member: &mut SessionState,
        now: u64,
    ) -> Result<BrowserTableRetirementReceipt, BrowserError> {
        let frost_conflict = member
            .member
            .negotiation_review(now)
            .map_err(core_error)?
            .is_some_and(|review| {
                review.frost.is_some()
                    && review.outcome == roundtable::table::negotiation::Outcome::Conflict
            });

        if member.member.is_certified()
            || (!member.member.is_cancelled() && !frost_conflict)
            || member.wallet.is_some()
        {
            return Err(invalid("only a stopped uncertified attempt may be retired"));
        }
        self.reconcile_negotiated_member(member, now)?;
        let context = member.member.context().clone();
        let id = self.context_owner(&context);
        // The source's protected fence precedes destination activation. A failed
        // copy can be repeated to this same target, but cannot revive the source.
        self.negotiated_owners.remove(&id);
        let owner = member
            .member
            .retire_negotiated(&self.store.negotiation_layout(&id)?, now)
            .map_err(core_error)?;
        if self.negotiated_owners.len() >= MAX_ACTIVE {
            let remove = self
                .negotiated_owners
                .keys()
                .next()
                .cloned()
                .expect("bounded owners");
            self.negotiated_owners.remove(&remove);
        }
        self.negotiated_owners.insert(id.clone(), owner);
        let mut record = self.records[&id].clone();
        record.owner = 2;
        self.save(&id, record)?;
        self.prepare_negotiated_owner(&id, now)?;
        Ok(BrowserTableRetirementReceipt {
            retirement_id: id[2..].to_owned(),
            table_fingerprint: fingerprint(&context),
            notification_retained: true,
        })
    }
    /// The exclusive app decision is durable before the protected protocol
    /// refusal is created. Recovery repeats this safely without new consent.
    pub(super) fn prepare_negotiated_owner(
        &mut self,
        id: &str,
        now: u64,
    ) -> Result<(), BrowserError> {
        if self.drive_in_flight {
            return Err(invalid("notification delivery is still running"));
        }
        let mut record = self
            .records
            .get(id)
            .cloned()
            .ok_or_else(|| invalid("refusal owner missing"))?;
        let now = now.max(record.cursor.unwrap_or(0));
        let refusal = record.decision == BrowserTableInvitationDecision::Rejected
            || record.negotiated_refusal.is_some();
        if !refusal && record.owner != 2 {
            return Err(invalid("no authorized refusal delivery"));
        }
        if !self.negotiated_owners.contains_key(id) {
            if self.negotiated_owners.len() >= MAX_ACTIVE {
                let remove = self
                    .negotiated_owners
                    .keys()
                    .next()
                    .cloned()
                    .expect("bounded owner");
                self.negotiated_owners.remove(&remove);
            }
            let layout = self.store.negotiation_layout(id)?;
            let owner = if let Some(raw) = record.invitation.as_ref() {
                let invitation = validate_invitation(raw, self.network)?;
                Participant::refusal_owner(
                    &layout,
                    invitation
                        .negotiated().clone(),
                    now,
                )
            } else {
                Participant::reopen_refusal(&layout, now)
            }
            .map_err(core_error)?;
            self.negotiated_owners.insert(id.to_owned(), owner);
        }
        let owner = self.negotiated_owners.get_mut(id).expect("opened owner");
        if !refusal {
            let frost_conflict = owner
                .review(now)
                .map_err(core_error)?
                .frost
                .is_some_and(|f| {
                    f.stage == roundtable::table::negotiation::FrostFormationStage::Conflict
                });

            if !frost_conflict {
                return Err(invalid("no authorized stopped-formation delivery"));
            }
        }
        if record.decision == BrowserTableInvitationDecision::Rejected {
            owner.reject(now).map_err(core_error)?;
        }
        if let Some(proof) = &record.negotiated_refusal {
            owner.retain_refusal(proof, now).map_err(core_error)?;
        }
        if record.negotiated_refusal.is_none() {
            record.negotiated_refusal = owner.refusals().map_err(core_error)?.into_iter().next();
        }
        owner.retain_refusal_owner().map_err(core_error)?;
        record.invitation = None;
        let review = owner.review(now).map_err(core_error)?;
        record.owner = 2;
        record.window_end = review.service_deadline;
        record.next_generation = review.next_wake.unwrap_or(review.service_deadline);
        record.cursor = Some(record.cursor.unwrap_or(0).max(now));
        self.save(id, record)
    }
    pub(super) fn save_negotiated_observation(
        &mut self,
        review: &mut ReviewState,
        now: u64,
    ) -> Result<(), BrowserError> {
        let proof = review
            .negotiated_refusal
            .as_ref()
            .ok_or_else(|| invalid("no authenticated refusal"))?
            .clone();
        let invitation = review
            .invitation
            .as_ref()
            .ok_or_else(|| invalid("review closed"))?;
        let id = record_name_for(
            &self.store,
            invitation.context(),
            invitation.identity.my_slot,
            false,
        );
        let mut record = if let Some(record) = self.records.get(&id) {
            record.clone()
        } else {
            self.require_decision_capacity()?;
            Record::from_review(review, BrowserTableInvitationDecision::Undecided)?
        };
        record.negotiated_refusal = Some(proof);
        self.save(&id, record)?;
        self.prepare_negotiated_owner(&id, now)?;
        review.snapshot.durable = true;
        Ok(())
    }
    pub(super) fn retry_negotiated(
        &mut self,
        fingerprint_id: &str,
        now: u64,
    ) -> Result<(), BrowserError> {
        let id = self
            .records
            .iter()
            .find(|(_, r)| {
                r.negotiated_refusal.is_some()
                    && fingerprint(&r.context) == fingerprint_id
            })
            .map(|(id, _)| id.clone());
        let Some(id) = id else {
            return Err(invalid("cancellation owner is missing"));
        };
        self.prepare_negotiated_owner(&id, now)?;
        self.negotiated_owners
            .get_mut(&id)
            .expect("opened owner")
            .retry_delivery(now)
            .map_err(core_error)?;
        self.prepare_negotiated_owner(&id, now)?;
        Ok(())
    }
    /// Public owner retention can outlive the wallet without a member refusing
    /// formation. Project its existing lease independently of cancellation UI.
    pub(super) fn retained_negotiated_recovery_execution(
        &self,
        now: u64,
    ) -> (Option<BrowserTableExecution>, usize, bool) {
        let owners = self
            .records
            .values()
            .filter(|record| {
                record.owner == 2
                    && record.negotiated_refusal.is_none()
                    && record.decision != BrowserTableInvitationDecision::Rejected
                    && now.max(record.cursor.unwrap_or(0)) < record.window_end
            })
            .collect::<Vec<_>>();
        if owners.is_empty() {
            return (None, 0, false);
        }
        let next_wake = owners
            .iter()
            .map(|record| {
                record
                    .next_generation
                    .max(now.max(record.cursor.unwrap_or(0)))
                    .min(record.window_end)
            })
            .min();
        let runnable = owners
            .iter()
            .any(|record| record.next_generation <= now.max(record.cursor.unwrap_or(0)));
        (
            Some(BrowserTableExecution {
                // A reopened owner is loaded lazily by drive_notifications.
                // This flag identifies retained relay work, not an open socket.
                relay_active: true,
                service_eligible: true,
                service_deadline_unix: owners.iter().map(|record| record.window_end).max(),
                next_wake_unix: next_wake,
                // The cancellation retry API cannot manufacture a new public
                // recovery lease when there is no refusal to retry.
                retry_available: false,
            }),
            owners.len(),
            runnable,
        )
    }

    pub(super) fn negotiated_notifications(&self, now: u64) -> Vec<BrowserTableNotificationRecord> {
        self.records
            .iter()
            .filter_map(|(id, r)| {
                let proof = r.negotiated_refusal.as_ref()?;
                let effective = now.max(r.cursor.unwrap_or(0));
                let active = r.owner == 2 && effective < r.window_end;
                let retry = active.then_some(r.next_generation.max(effective));
                Some(BrowserTableNotificationRecord {
                    decision_id: id[2..].to_owned(),
                    table_fingerprint: fingerprint(&r.context),
                    table_name: r.table_name.clone(),
                    threshold: u32::from(r.context.threshold),
                    participant_count: u32::from(r.context.members),
                    initial_member_name: r.initial_member_name.clone(),
                    network: self.network,
                    local_decision: r.decision,
                    cancellation_id: hex(&proof.id()),
                    canceled_seat: u32::from(proof.seat()) + 1,
                    relay_count: count_u32(r.relays.formation().len()),
                    acknowledged_mask: 0,
                    acknowledged_relay_count: 0,
                    pending: active,
                    runnable: active && r.next_generation <= effective,
                    retry_at: retry,
                    generation: 0,
                    event_id: None,
                    delivery: None,
                    service_eligible: active,
                    service_deadline_unix: Some(r.window_end),
                    relay_active: self.negotiated_owners.contains_key(id),
                    next_wake_unix: retry,
                    retry_available: r.owner == 2,
                })
            })
            .collect()
    }
}
impl BrowserTableInvitationDecisions {
    pub(super) fn complete_negotiated_acceptance(
        &self,
        id: String,
        initial: Record,
        runtime_home: String,
        runtime_custody_fd: i32,
        now: u64,
        execution: &crate::wallet::network_runtime::ExecutionToken,
    ) -> Result<Arc<BrowserTableSession>, BrowserError> {
        let log = self
            .developer_log()
            .with_table(Some(hex(&initial.context.wallet_id)));
        let _log_scope = log.nostr_scope();
        let observed = self.observe_before_install(&id, &initial, &runtime_home, execution, now)?;
        self.complete_negotiated_observed(
            id,
            &initial,
            observed,
            runtime_home,
            || Custody::from_fd(runtime_custody_fd),
            now,
            execution,
            log,
            None,
        )
    }

    pub(super) fn complete_negotiated_observed(
        &self,
        id: String,
        expected: &Record,
        observed: AcceptedObservation,
        runtime_home: String,
        custody: impl FnOnce() -> Result<Custody, BrowserError>,
        now: u64,
        execution: &crate::wallet::network_runtime::ExecutionToken,
        log: DeveloperLogContext,
        _source: Option<&installation_jobs::Source>,
    ) -> Result<Arc<BrowserTableSession>, BrowserError> {
        let refusal = observed;
        let mut state = self.lock()?;
        let mut record = state
            .records
            .get(&id)
            .cloned()
            .filter(|r| r.decision == BrowserTableInvitationDecision::AcceptedPending)
            .ok_or_else(|| invalid("acceptance has already completed"))?;
        if record.context != expected.context
            || record.digest != expected.digest
            || record.slot != expected.slot
            || record.initial_member_name != expected.initial_member_name
        {
            return Err(invalid("accepted installation changed while waiting"));
        }
        let pending_review = state
            .pending_review
            .as_ref()
            .and_then(std::sync::Weak::upgrade);
        let review_guard = pending_review.as_ref().map(|r| r.lock()).transpose()?;
        if review_guard.as_ref().is_some_and(|review| review.observing) {
            return Err(BrowserError::Execution {
                status: crate::wallet::BrowserExecutionStatus::Deferred,
                details: "Invitation observation is still being reduced".into(),
            });
        }
        let proof = record
            .negotiated_refusal
            .clone()
            .or_else(|| {
                review_guard
                    .as_ref()
                    .and_then(|r| r.negotiated_refusal.clone())
            })
            .or(refusal);
        if let Some(proof) = proof {
            record.negotiated_refusal = Some(proof);
            state.save(&id, record)?;

            let _invocation = execution.begin()?;
            state.prepare_negotiated_owner(&id, now)?;
            self.finish_acceptance_probe();
            return Err(invalid("the accepted table was refused"));
        }
        let _invocation = execution.begin()?;
        let bytes = record
            .invitation
            .as_ref()
            .ok_or_else(|| invalid("accepted invitation capsule missing"))?;
        let invitation = validate_invitation(bytes, state.network)?;
        let home = private_home(&runtime_home)?;

        let ownership = session_retirement::claim(&home)?;
        let custody = custody()?;
        let context = if crate::wallet::os::exists(home.join(METADATA_FILE)) {
            let context = read_context(&home, &custody)?;
            if context.invitation.as_deref() != Some(bytes.as_slice())
                || context.initial_member_name != record.initial_member_name
            {
                return Err(invalid("invitation differs from established table"));
            }
            context
        } else {
            let context = SessionContext {
                identity: invitation.identity.clone(),
                relay_sets: invitation.relay_sets().clone(),
                invitation: Some(bytes.to_vec()),
                name: invitation.name().to_owned(),
                initial_member_name: record.initial_member_name.clone(),
                wallet_kind: invitation_wallet_kind(&invitation)?,
            };
            write_context(&home, &custody, &context)?;
            context
        };

        let session = BrowserTableSession::construct_owned(home, custody, context, now, ownership)?;

        session.set_developer_log_context(log);
        record.decision = BrowserTableInvitationDecision::AcceptedInstalled;
        record.invitation = None;
        state.save(&id, record)?;

        state.pending_review = None;
        self.finish_acceptance_probe();
        Ok(session)
    }
}
