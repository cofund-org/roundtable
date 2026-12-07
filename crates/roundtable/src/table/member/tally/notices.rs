//! Bounded ordinary-table notification; no checkpoint replay or private work.
use super::*;
impl Member {
    pub(super) fn tally_notice_turn(
        &mut self,
        now: u64,
        execution: Option<(
            &mut crate::store::TallyIntakeExecution,
            &dyn crate::store::TallyStorageAdmission,
        )>,
    ) -> Result<(), SpendError> {
        if self.tally.as_ref().is_some_and(|s| s.completion.is_some()) {
            return Err(LedgerError::Pending.into());
        }
        // Production queueing is a stage of the original receive worker. No
        // missing-context fallback may open another owner or run a bare write.
        #[cfg(test)]
        let mut fixture = execution.is_none().then(|| {
            crate::store::TallyIntakeExecution::test_new(
                self.runtime_scope().unwrap(),
                crate::elapsed::Deadline::after(std::time::Duration::from_secs(5))
                    .unwrap(),
                1,
            )
        });
        #[cfg(test)]
        let test_admission = crate::store::TallyIntakeExecution::test_admission();
        #[cfg(test)]
        let execution = execution.or_else(|| {
            fixture.as_mut().map(|execution| {
                (
                    execution,
                    &test_admission as &dyn crate::store::TallyStorageAdmission,
                )
            })
        });
        let mut execution = execution;
        if let Some(target) = self.ledger.next_tally_notice_cleanup()? {
            let (execution, admission) = execution.as_mut().ok_or(LedgerError::Pending)?;
            execution.run_notice_cleanup(&mut self.ledger, target, *admission)?;
            // One cleanup unit replaces queueing this turn. It never drains a
            // backlog, publishes a replacement wrap or grants private work.
            return Ok(());
        }
        let supply = self.ledger.tally_supply()?;
        let state = self.tally.as_mut().ok_or(SpendError::NotFormed)?;
        let next = state
            .notice_after
            .and_then(|after| {
                supply
                    .notices
                    .range((std::ops::Bound::Excluded(after), std::ops::Bound::Unbounded))
                    .next()
            })
            .or_else(|| supply.notices.first_key_value());
        let Some((header, notice)) = next else {
            return Ok(());
        };
        state.notice_after = Some(*header);
        if self
            .ledger
            .tally_notice_accepted(*header, self.relay_list_hash)?
        {
            let work = self
                .ledger
                .prepare_tally_notice_acceptance(*header, self.relay_list_hash)?;
            #[cfg(test)]
            let lane = state.next_notice_lane.take();
            #[cfg(not(test))]
            let lane = None;
            let Some(lane) = checkpoint_lane(lane)? else {
                return Ok(());
            };
            state.completion = Some(signing::Completion::Notice(
                work.dispatch(&mut self.ledger, lane)?,
            ));
            return Ok(());
        }
        if self
            .ledger
            .tally_notice_projected(*header, self.relay_list_hash)?
        {
            return Ok(());
        }
        let (execution, admission) = execution.ok_or(LedgerError::Pending)?;
        let policy_id = notice
            .activation
            .scope()
            .map_err(|_| SpendError::Signing)?
            .0;
        let policy = self
            .ledger
            .tally_policy()?
            .filter(|p| p.id() == Ok(policy_id))
            .ok_or(SpendError::Signing)?;
        let mut wraps = Vec::new();
        for proof in [&notice.activation, &notice.retirement] {
            let original = envelope::open_original(
                &self.ledger.tally_checkpoint_event(proof)?,
                &self.stream,
                &policy,
                self.identity.my_slot,
                self.publisher.public(),
                Window {
                    table_created: self.identity.table_created,
                    backdate_margin: BACKDATE_MARGIN,
                    now,
                },
            )
            .map_err(|_| SpendError::Signing)?;
            if original.id() != proof.event()
                || original.checkpoint() != &proof.checkpoint().map_err(|_| SpendError::Signing)?
            {
                return Err(SpendError::Signing);
            }
            wraps.push(
                build::wrap_retained_seal(
                    &self.stream,
                    &self.publisher,
                    &policy.wallet,
                    original.seal(),
                    now,
                    &mut self.runtime,
                )
                .map_err(|_| SpendError::Signing)?,
            );
        }
        execution.run_notice(
            &mut self.ledger,
            *header,
            &wraps
                .iter()
                .map(|m| OutboxRow {
                    event_id: &m.id,
                    event_json: &m.event,
                    created_at: now,
                    size_class: m.event.len() as u32,
                    relay_list_hash: &self.relay_list_hash,
                })
                .collect::<Vec<_>>(),
            admission,
            |outgoing| {
                for (event, body) in outgoing {
                    self.courier.publish(event, body, 0);
                }
            },
        )?;
        Ok(())
    }
}
