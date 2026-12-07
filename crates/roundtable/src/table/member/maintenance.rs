//! Maintenance has a durable policy, but no new payment authority.
use super::*;
use crate::socket::outbox::{MaintenanceSend, PublicationPurpose, PublicationState};
use crate::store::orderings::{MaintenanceBatch, NewGeneration};
use crate::table::republication::{self as policy, MaintenanceSnapshot};

impl Member {
    fn filter_proposal_maintenance_artifact(
        &self,
        artifact: &mut Option<crate::store::orderings::RetainedArtifact>,
    ) -> Result<(), LedgerError> {
        if let Some(candidate) = artifact {
            let allowed =
                self.proposal_artifact_eligible(candidate)
                    .map_err(|error| match error {
                        SpendError::Store(error) => error,
                        _ => LedgerError::ContextMismatch,
                    })?;
            if !allowed {
                *artifact = None;
            }
        }
        Ok(())
    }

    pub(super) fn drive_maintenance(&mut self, now: u64) -> Result<(), DriveError> {
        if self.plane != Plane::Table || self.formation.wave() != Wave::Formed {
            return Ok(());
        }
        self.repair_proposal_control_carrier(now)?;
        let usable = self.courier.maintenance_usable_relays();
        let mut view = self.ledger.maintenance_view_for(now, usable)?;
        self.filter_proposal_maintenance_artifact(&mut view.artifact)?;
        let mut bytes = view.credits.bytes / policy::BYTE_SCALE;
        let can_mint = usable != 0
            && view.pending.saturating_sub(view.expired.len()) < policy::MAX_PENDING
            && view.credits.generations >= policy::GENERATION_COST
            && view.last_mint.is_none_or(|at| now > at);
        // Refuse optional allocation before encryption, signing and readback.
        // The exact public envelope length needs no entropy or signing. This
        // is only a preflight; actual bytes and commit still check admission.
        let (candidate, capacity_deferred) =
            if can_mint && bytes >= (65536 + 10) * self.relays.len() as u64 {
                match view.artifact.as_ref() {
                    Some(artifact) => {
                        let event_bytes = crate::envelope::build::retained_wrap_bytes(
                            artifact.seal_json.len(),
                            now.saturating_sub(60),
                        )
                        .map_err(|_| DriveError::InvalidArtifact)?;
                        match self.ledger.preflight_maintenance_generation(event_bytes) {
                            Ok(()) => (Some(artifact), false),
                            Err(LedgerError::Capacity) => (None, true),
                            Err(error) => return Err(error.into()),
                        }
                    }
                    None => (None, false),
                }
            } else {
                (None, false)
            };
        // Mint at most one artifact, and only when a full worst-case initial
        // fanout can fit. Actual encoded bytes, not this estimate, are charged.
        let minted = candidate
            .map(|artifact| self.mint_retained_artifact(artifact, now))
            .transpose()
            .map_err(|_| DriveError::InvalidArtifact)?;
        // A protected payment reservation may fill the optional SQL allowance.
        // Defer only this read-only admission refusal, before spending credits
        // or committing a generation. Keep owed sends and expiry work moving.
        let (minted, capacity_deferred) = match minted {
            Some((wrap, size_class)) => {
                match self
                    .ledger
                    .preflight_maintenance_generation(wrap.event.len())
                {
                    Ok(()) => (Some((wrap, size_class)), false),
                    Err(LedgerError::Capacity) => (None, true),
                    Err(error) => return Err(error.into()),
                }
            }
            None => (None, capacity_deferred),
        };
        if let Some((minted, _)) = &minted {
            bytes = bytes.saturating_sub(
                crate::socket::grammar::build_event(&minted.event).len() as u64
                    * self.relays.len() as u64,
            );
        }
        let mut sends = Vec::new();
        // Protect credit accumulation for a due initial fanout. Existing first
        // attempts may finish, but repeated failures cannot consume its refill.
        let reserve_fanout =
            can_mint && !capacity_deferred && view.artifact.is_some() && minted.is_none();
        // Courier sorts usable initial attempts before repeated failures.
        let mut candidates = self.courier.maintenance_candidates(now);
        candidates.sort_by_key(|send| {
            (
                !send.usable,
                !send.first_attempt,
                (send.event_id, send.relay) <= view.last_send,
                send.event_id,
                send.relay,
            )
        });
        for send in candidates {
            if !self.proposal_send_allowed(&send.event_id, now)? {
                continue;
            }
            if send.usable
                && (!reserve_fanout || send.first_attempt)
                && bytes >= send.encoded_bytes as u64
            {
                bytes -= send.encoded_bytes as u64;
                sends.push(send);
            }
        }
        if minted.is_none() && sends.is_empty() && view.expired.is_empty() {
            return Ok(());
        }
        let new = minted.as_ref().map(|(minted, size_class)| NewGeneration {
            artifact: view.artifact.as_ref().expect("minted from artifact"),
            row: OutboxRow {
                event_id: &minted.id,
                event_json: &minted.event,
                created_at: now.saturating_sub(60),
                size_class: *size_class,
                relay_list_hash: &self.relay_list_hash,
            },
            relay_count: self.relays.len() as u8,
        });
        let generation = self.ledger.commit_maintenance(MaintenanceBatch {
            now,
            expired: &view.expired,
            new,
            sends: &sends,
        })?;
        Cut::AfterCommitBeforePublish.reached();
        for id in &view.expired {
            self.courier.retire_maintenance(id);
        }
        if let Some((minted, _)) = minted {
            let id = minted.id;
            self.courier.publish_maintenance(
                id,
                minted.event,
                0,
                view.artifact.as_ref().expect("artifact").logical_id,
                generation,
                now.saturating_add(policy::LIFETIME),
            );
            self.courier
                .observe_publication_txid(&id, view.artifact.as_ref().expect("artifact").txid);
            for update in self.ledger.publication_updates_for(&[id])? {
                if self.courier.outbox().row(&id).is_some() {
                    self.courier
                        .restore_publication(update)
                        .map_err(|_| LedgerError::Io)?;
                }
            }
            // Initial fanout was reserved in the enqueue transaction. Grant
            // only currently usable due targets; unused credits are lost.
            for send in self.courier.maintenance_candidates(now) {
                if send.event_id == id && send.usable {
                    self.courier
                        .grant_maintenance_send(id, send.relay)
                        .map_err(|_| LedgerError::Io)?;
                }
            }
            self.meter.minted(MeterPlane::Table, id);
        }
        for MaintenanceSend {
            event_id, relay, ..
        } in sends
        {
            self.courier
                .grant_maintenance_send(event_id, relay)
                .map_err(|_| LedgerError::Io)?;
        }
        Ok(())
    }

    pub(super) fn maintenance_status(&self, now: u64) -> Result<MaintenanceSnapshot, LedgerError> {
        let mut status = fixed_session::measure_public_work("status-maintenance-snapshot", || {
            self.ledger.maintenance_snapshot(now)
        })?;
        if self.plane != Plane::Table
            || self.formation.wave() != Wave::Formed
            || self.ensure_usable().is_err()
        {
            return Ok(status);
        }
        let usable = self.courier.maintenance_usable_relays();
        let mut view = fixed_session::measure_public_work("status-maintenance-view", || {
            self.ledger.maintenance_view_for(now, usable)
        })?;
        fixed_session::measure_public_work("status-maintenance-artifact", || {
            self.filter_proposal_maintenance_artifact(&mut view.artifact)
        })?;
        let mut wakes = Vec::new();
        if let Some(expiry) = view.next_expiry {
            wakes.push(expiry.max(now));
        }
        // Relay candidates and persisted relay rows can name the same exact
        // event repeatedly. Share one fresh check only within this immutable
        // display observation. No result survives the call or authorizes I/O.
        let mut observed = std::collections::BTreeMap::new();
        let mut allowed = |event: &[u8; 32]| -> Result<bool, LedgerError> {
            if let Some(allowed) = observed.get(event) {
                return Ok(*allowed);
            }
            let allowed = self.proposal_send_allowed(event, now)?;
            observed.insert(*event, allowed);
            Ok(allowed)
        };
        if usable != 0 {
            if view.pending < policy::MAX_PENDING {
                if let Some(due) = view.next_due {
                    let mut wake = due.max(now);
                    if view.credits.generations < policy::GENERATION_COST {
                        wake =
                            wake.max(view.credits.at.saturating_add(
                                policy::GENERATION_COST - view.credits.generations,
                            ));
                    }
                    if let Some(last) = view.last_mint {
                        wake = wake.max(last.saturating_add(1));
                    }
                    wake = wake.max(
                        view.credits
                            .byte_ready_at((65536 + 10) * self.relays.len() as u64, now),
                    );
                    wakes.push(wake);
                }
            }
            for candidate in self.courier.maintenance_candidates(now) {
                if !fixed_session::measure_public_work("status-maintenance-candidate", || {
                    allowed(&candidate.event_id)
                })? {
                    continue;
                }
                if candidate.usable {
                    let protect_fanout = !candidate.first_attempt
                        && view.artifact.is_some()
                        && view.pending < policy::MAX_PENDING
                        && view.credits.generations >= policy::GENERATION_COST;
                    let charge = if protect_fanout {
                        (65536 + 10) * self.relays.len() as u64
                    } else {
                        candidate.encoded_bytes as u64
                    };
                    wakes.push(view.credits.byte_ready_at(charge, now));
                }
            }
            let updates = fixed_session::measure_public_work("status-maintenance-updates", || {
                self.ledger
                    .publication_updates_for(&self.courier.publication_events())
            })?;
            for update in updates {
                if !fixed_session::measure_public_work("status-maintenance-update", || {
                    allowed(&update.event_id)
                })? {
                    continue;
                }
                if usable & (1 << update.relay) == 0 {
                    continue;
                }
                if let PublicationState::Pending { not_before, .. } = update.state {
                    if not_before <= now {
                        continue;
                    }
                    if matches!(
                        self.ledger.publication_purpose(&update.event_id)?,
                        PublicationPurpose::Maintenance { .. }
                    ) {
                        // Conservative encoded ceiling prevents a retry timer
                        // spinning while byte credits are still exhausted.
                        let charge = if view.artifact.is_some()
                            && view.pending < policy::MAX_PENDING
                            && view.credits.generations >= policy::GENERATION_COST
                        {
                            (65536 + 10) * self.relays.len() as u64
                        } else {
                            65536 + 10
                        };
                        wakes.push(not_before.max(view.credits.byte_ready_at(charge, now)));
                    }
                }
            }
        }
        status.next_action_at = wakes.into_iter().min();
        Ok(status)
    }
}
