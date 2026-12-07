//! Proposal persistence inside the Ledger's lease and transaction boundary.
use super::*;
use crate::store::proposal_journal::Record;
use crate::store::proposals::*;
use rusqlite::{params, Transaction};

fn key(txid: &Txid) -> [u8; 32] {
    txid.to_byte_array()
}
fn number(value: u64) -> Result<i64, LedgerError> {
    i64::try_from(value).map_err(|_| LedgerError::ContextMismatch)
}
fn ensure_state(tx: &Transaction<'_>, txid: &[u8; 32]) -> Result<(), LedgerError> {
    tx.execute("INSERT OR IGNORE INTO proposal_state(txid,sequence) VALUES(?1,(SELECT COALESCE(MAX(sequence),0)+1 FROM proposal_state))",[txid.as_slice()])?;
    Ok(())
}
fn apply_record(tx: &Transaction<'_>, record: &LifecycleJournal) -> Result<(), LedgerError> {
    match record {
        LifecycleJournal::PreparationIntent(_) | LifecycleJournal::ResumeOperation { .. } => {}
        LifecycleJournal::Origin { txid, terms } => {
            ensure_state(tx, txid)?;
            tx.execute("UPDATE proposal_state SET origin=?2,terms_id=?3,header_digest=?4,generation=generation+1,revision=revision+1 WHERE txid=?1 AND origin IS NULL",
                params![txid.as_slice(),terms.proof,terms.terms_id.as_slice(),terms.header_digest.as_slice()])?;
        }
        LifecycleJournal::Decline {
            txid,
            decline,
            local,
            operation_id,
        } => {
            ensure_state(tx, txid)?;
            let was_local: bool = tx
                .query_row(
                    "SELECT local_declined<>0 FROM proposal_state WHERE txid=?1",
                    [txid.as_slice()],
                    |row| row.get(0),
                )?;
            let added=tx.execute("INSERT OR IGNORE INTO proposal_declines(txid,slot,proof,local,operation_id) VALUES(?1,?2,?3,?4,?5)",params![txid.as_slice(),decline.slot,decline.proof,local,operation_id.map(|id|id.to_vec())])?;
            if *local && operation_id.is_none() {
                tx.execute(
                    "UPDATE proposal_declines SET observed_on_relay=1 WHERE txid=?1 AND slot=?2",
                    params![txid.as_slice(), decline.slot],
                )?;
            }
            // A recovered proof can independently establish our own refusal.
            if *local {
                tx.execute("UPDATE proposal_declines SET local=1,operation_id=COALESCE(operation_id,?3) WHERE txid=?1 AND slot=?2",params![txid.as_slice(),decline.slot,operation_id.map(|id|id.to_vec())])?;
            }
            tx.execute("UPDATE proposal_state SET local_declined=MAX(local_declined,?2),generation=generation+?3,revision=revision+?3,activity_revision=activity_revision+?3 WHERE txid=?1",params![txid.as_slice(),local,i64::from(added>0 || (*local && !was_local))])?;
        }
        LifecycleJournal::Closure { .. } => return Err(LedgerError::ContextMismatch),
        LifecycleJournal::ClosureRecorded { txid, notice, .. } => {
            ensure_state(tx, txid)?;
            let column = "closed_declines";
            tx.execute(&format!("UPDATE proposal_state SET {column}=1,generation=generation+1,revision=revision+1,activity_revision=activity_revision+1 WHERE txid=?1 AND {column}=0"),[txid.as_slice()])?;
            if let Some(sequence) = notice {
                    let code = 0;
                    if *sequence == 0 {
                        return Err(LedgerError::ContextMismatch);
                    }
                    let existing: Option<(Vec<u8>, i64)> = tx
                        .query_row(
                            "SELECT txid,cause FROM proposal_notices WHERE sequence=?1",
                            [number(*sequence)?],
                            |r| Ok((r.get(0)?, r.get(1)?)),
                        )
                        .optional()?;
                    if existing
                        .as_ref()
                        .is_some_and(|(id, c)| id.as_slice() != txid || *c != code)
                    {
                        return Err(LedgerError::ContextMismatch);
                    }
                    let held: Option<(u64, i64)> = tx
                        .query_row(
                            "SELECT sequence,cause FROM proposal_notices WHERE txid=?1",
                            [txid.as_slice()],
                            |r| Ok((r.get(0)?, r.get(1)?)),
                        )
                        .optional()?;
                    if held.is_some_and(|(old, old_cause)| old != *sequence || old_cause != code) {
                        return Err(LedgerError::ContextMismatch);
                    }
                    tx.execute("INSERT OR IGNORE INTO proposal_notices(sequence,txid,cause) VALUES(?1,?2,?3)",params![number(*sequence)?,txid.as_slice(),code])?;
            }
        }
        LifecycleJournal::DispatchPause {
            txid,
            generation,
            paused,
            anchor,
        } => {
            ensure_state(tx, txid)?;
            tx.execute("UPDATE proposal_state SET dispatch_paused=?2,pause_generation=?3,pause_anchor=?4,revision=revision+1 WHERE txid=?1 AND pause_generation<?3",params![txid.as_slice(),paused,number(*generation)?,anchor.as_slice()])?;
        }
        LifecycleJournal::Discard { txid, incarnation } => {
            ensure_state(tx, txid)?;
            tx.execute(
                "UPDATE proposal_state SET incarnation=?2 WHERE txid=?1 AND incarnation<?2",
                params![txid.as_slice(), number(*incarnation)?],
            )?;
            tx.execute("DELETE FROM proposal_inputs WHERE txid=?1 AND EXISTS(SELECT 1 FROM proposal_state WHERE txid=?1 AND incarnation=?2)",params![txid.as_slice(),number(*incarnation)?])?;
            tx.execute("DELETE FROM motions WHERE txid=?1 AND EXISTS(SELECT 1 FROM proposal_state WHERE txid=?1 AND incarnation=?2)",params![txid.as_slice(),number(*incarnation)?])?;
            tx.execute("UPDATE proposal_state SET discarded=1,generation=generation+1,revision=revision+1 WHERE txid=?1 AND incarnation=?2 AND discarded=0",params![txid.as_slice(),number(*incarnation)?])?;
        }
        LifecycleJournal::Quorum { txid } => {
            ensure_state(tx, txid)?;
            tx.execute(
                "UPDATE proposal_state SET quorum_complete=1,revision=revision+1,activity_revision=activity_revision+1 WHERE txid=?1 AND quorum_complete=0",
                [txid.as_slice()],
            )?;
            tx.execute(
                "UPDATE motions SET signing_complete=1 WHERE txid=?1 AND signing_complete=0",
                [txid.as_slice()],
            )?;
        }
        LifecycleJournal::Observed { txid } => {
            ensure_state(tx, txid)?;
            tx.execute(
                "UPDATE proposal_state SET observed_broadcast=1,activity_revision=activity_revision+1 WHERE txid=?1 AND observed_broadcast=0",
                [txid.as_slice()],
            )?;
        }
        LifecycleJournal::BroadcastAttempt { txid, at } => {
            ensure_state(tx, txid)?;
            tx.execute(
                "UPDATE proposal_state SET broadcast_attempted=1 WHERE txid=?1",
                [txid.as_slice()],
            )?;
            tx.execute("UPDATE motions SET broadcast_attempted_at=MAX(COALESCE(broadcast_attempted_at,0),?2) WHERE txid=?1",params![txid.as_slice(),number(*at)?])?;
        }
        LifecycleJournal::NoticeAcknowledged { high_water } => {
            tx.execute(
                "UPDATE proposal_policy SET notices_ack=MAX(notices_ack,?1) WHERE singleton=1",
                [number(*high_water)?],
            )?;
        }
        LifecycleJournal::LocalStop { txid } => {
            ensure_state(tx, txid)?;
            tx.execute("UPDATE proposal_state SET local_stopped=1,generation=generation+1,revision=revision+1,activity_revision=activity_revision+1 WHERE txid=?1 AND local_stopped=0",
                [txid.as_slice()])?;
        }
    }
    Ok(())
}

impl Ledger {
    /// Read an exact caller intent association. Absence never proves no draft was
    /// retained before an interrupted association write.
    pub fn preparation_association(
        &self,
        intent: &[u8; 32],
    ) -> Result<Option<PreparationAssociation>, LedgerError> {
        self.ensure_usable()?;
        self.with_journal_index(|index| Ok(index.lifecycle.preparation(intent).cloned()))
    }
    /// Historical local refusal receipt. This is read-only evidence of an exact
    /// operation, not authority to repeat it or evidence of relay delivery.
    pub fn retained_decline_operation(
        &self,
        txid: &Txid,
        operation: &[u8; 32],
    ) -> Result<bool, LedgerError> {
        self.ensure_usable()?;
        self.store.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM proposal_declines WHERE operation_id=?1 AND txid=?2 AND local=1)",
            params![operation.as_slice(), key(txid).as_slice()], |row| row.get(0),
        ).map_err(|_| LedgerError::Io)
    }

    /// Historical resume receipt for the exact reviewed transaction. A later
    /// pause does not erase completion of the old operation and this lookup
    /// must never change the current pause state.
    pub fn retained_resume_operation(
        &self,
        txid: &Txid,
        operation: &[u8; 32],
        review: &[u8; 32],
    ) -> Result<bool, LedgerError> {
        self.ensure_usable()?;
        self.with_journal_index(|index| Ok(index.lifecycle.resume(operation).is_some_and(|receipt| {
            receipt.txid == key(txid) && receipt.review_commitment == *review
        })))
    }

    /// Associate an already durably retained private draft. The association is
    /// recorded in the protected journal. A failure before that write leaves
    /// the draft available without an association.
    pub fn associate_preparation(
        &mut self,
        association: PreparationAssociation,
    ) -> Result<(), LedgerError> {
        self.check_durable()?;
        if let Some(existing) = self.preparation_association(&association.intent_id)? {
            return if existing == association {
                Ok(())
            } else {
                Err(LedgerError::ContextMismatch)
            };
        }
        let txid = Txid::from_byte_array(association.txid);
        let state = self
            .proposal_lifecycle(&txid)?
            .ok_or(LedgerError::NoSuchMotion)?;
        if state.incarnation != association.incarnation || !self.is_private_preparation(&txid)? {
            return Err(LedgerError::StaleProposal);
        }
        self.commit_lifecycle_records(&[LifecycleJournal::PreparationIntent(association)])
    }
    #[cfg(test)]
    /// Whether an actual local reviewed F1 exists, excluding recovered evidence.
    pub fn has_reviewed_signing_intent(&self, txid: &Txid) -> Result<bool, LedgerError> {
        Ok(self.has_signing_intent(txid)
            && self
                .exact_authorization(txid)?
                .is_none_or(|record| !record.recovered))
    }
    pub(super) fn prepare_control_records(
        &self,
        batch: &CommitBatch<'_>,
    ) -> Result<Vec<LifecycleJournal>, LedgerError> {
        let controls = batch.controls;
        let indices = batch.indices;
        self.check_durable()?;
        if controls.len() > 320 || indices.len() > 64 {
            return Err(LedgerError::Capacity);
        }
        for index in indices {
            if index.inputs.len() > 112
                || index
                    .summary
                    .as_ref()
                    .is_some_and(|summary| summary.len() > 4096)
                || index
                    .recipient
                    .as_ref()
                    .is_some_and(|recipient| recipient.len() > 512)
            {
                return Err(LedgerError::Capacity);
            }
            if index
                .recovered_authorization
                .as_ref()
                .is_some_and(|record| !record.recovered || record.txid != index.txid)
            {
                return Err(LedgerError::ContextMismatch);
            }
        }
        let mut records = Vec::new();
        let mut planned =
            std::collections::BTreeMap::<Txid, (Option<OriginTerms>, BTreeSet<u8>, bool)>::new();
        for update in controls {
            if update.members > 20
                || update.members < 2
                || update.threshold == 0
                || update.threshold > update.members
                || update.my_slot >= update.members
                || update.declines.len() > 20
            {
                return Err(LedgerError::ContextMismatch);
            }
            // The held header, or this batch's first sighting of it.
            let Some(header) = self
                .motion(&update.txid)?
                .map(|motion| motion.header)
                .or_else(|| {
                    batch
                        .sighted
                        .iter()
                        .find(|s| s.header.txid == update.txid)
                        .map(|s| s.header.clone())
                })
            else {
                continue;
            };
            let state = self.proposal_lifecycle(&update.txid)?;
            let plan = planned.entry(update.txid).or_insert_with(|| {
                (
                    state.as_ref().and_then(|s| s.origin.clone()),
                    state
                        .as_ref()
                        .map(|s| s.declines.iter().map(|d| d.slot).collect())
                        .unwrap_or_default(),
                    state.as_ref().is_some_and(|s| s.closed_by_declines),
                )
            });
            if let Some(origin) = &update.origin {
                validate_terms(origin)?;
                let configuration = self.current_configuration_id()?;
                let header_matches = crate::table::proposal_lifecycle::header_digest_for_profile(
                    &header,
                    configuration,
                )
                .is_ok_and(|digest| digest == origin.header_digest);
                let may_pin = !self.has_signing_intent(&update.txid)
                    || self
                        .exact_authorization(&update.txid)?
                        .is_some_and(|a| a.recovered && a.terms_id.is_none());
                if header_matches && plan.0.is_none() && may_pin {
                    records.push(LifecycleJournal::Origin {
                        txid: key(&update.txid),
                        terms: origin.clone(),
                    });
                    plan.0 = Some(origin.clone());
                }
            }
            for decline in &update.declines {
                if decline.slot >= update.members
                    || decline.proof.is_empty()
                    || decline.proof.len() > 512
                {
                    return Err(LedgerError::ContextMismatch);
                }
                if plan.1.insert(decline.slot) {
                    records.push(LifecycleJournal::Decline {
                        txid: key(&update.txid),
                        decline: decline.clone(),
                        local: decline.slot == update.my_slot,
                        operation_id: None,
                    });
                }
            }
            if !plan.2 && plan.1.len() >= usize::from(update.members - update.threshold + 1) {
                records.push(LifecycleJournal::Closure {
                    txid: key(&update.txid),
                    cause: ClosureCause::Declines,
                });
                plan.2 = true;
            }
        }
        for sighting in batch.sighted {
            if sighting.signing_complete && self.proposal_lifecycle(&sighting.header.txid)?.is_none_or(|state|!state.quorum_complete) && !records.iter().any(|record|matches!(record,LifecycleJournal::Quorum {txid} if *txid==key(&sighting.header.txid))) {records.push(LifecycleJournal::Quorum {txid:key(&sighting.header.txid)});}
        }
        for index in indices {
            if index.quorum_complete && self.proposal_lifecycle(&index.txid)?.is_none_or(|s|!s.quorum_complete) && !records.iter().any(|record|matches!(record,LifecycleJournal::Quorum {txid} if *txid==key(&index.txid))) {records.push(LifecycleJournal::Quorum {txid:key(&index.txid)});}
        }
        Ok(records)
    }

    pub(super) fn apply_proposal_controls(
        &self,
        tx: &Transaction<'_>,
        controls: &[ProposalControlUpdate],
        records: &[LifecycleJournal],
        artifacts: &[RetainedArtifact],
    ) -> Result<(), LedgerError> {
        for record in records {
            apply_record(tx, record)?;
        }
        for update in controls {
            let known: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM motions WHERE txid=?1)",
                    [key(&update.txid).as_slice()],
                    |row| row.get(0),
                )?;
            if known {
                if update.origin_carried
                    && artifacts
                        .iter()
                        .any(|artifact| artifact.txid == update.txid)
                {
                    if let Some(origin) = &update.origin {
                        tx.execute("UPDATE proposal_state SET control_generation=MAX(control_generation,1) WHERE txid=?1 AND terms_id=?2 AND NOT EXISTS(SELECT 1 FROM proposal_declines d WHERE d.txid=proposal_state.txid)",params![key(&update.txid).as_slice(),origin.terms_id.as_slice()])?;
                    }
                }
                if update.origin.is_some() {
                    tx.execute(
                        "DELETE FROM proposal_orphans WHERE txid=?1 AND slot=?2 AND kind=0",
                        params![key(&update.txid).as_slice(), update.origin_slot],
                    )?;
                }
                for decline in &update.declines {
                    if decline.slot == update.my_slot {
                        tx.execute("UPDATE proposal_declines SET observed_on_relay=1 WHERE txid=?1 AND slot=?2",params![key(&update.txid).as_slice(),decline.slot])?;
                    }
                    tx.execute(
                        "DELETE FROM proposal_orphans WHERE txid=?1 AND slot=?2 AND kind=1",
                        params![key(&update.txid).as_slice(), decline.slot],
                    )?;
                }
                // Preserve one verified complete carrier per semantic proof set.
                // Its original envelope already provides repair; do not mint a
                // second local copy merely because its transport author differs.
                if let Some(artifact) = &update.artifact {
                    if artifact.txid != update.txid {
                        return Err(LedgerError::ContextMismatch);
                    }
                    let terms_id: Option<Vec<u8>> = tx
                        .query_row(
                            "SELECT terms_id FROM proposal_state WHERE txid=?1",
                            [key(&update.txid).as_slice()],
                            |row| row.get(0),
                        )?;
                    let origin_covered = terms_id.as_ref().is_none_or(|id| {
                        update
                            .origin
                            .as_ref()
                            .is_some_and(|origin| origin.terms_id.as_slice() == id.as_slice())
                    });
                    let mut query = tx
                        .prepare("SELECT slot FROM proposal_declines WHERE txid=?1")?;
                    let slots = query
                        .query_map([key(&update.txid).as_slice()], |row| row.get::<_, u8>(0))?
                        .collect::<Result<Vec<_>, _>>()?;
                    if origin_covered
                        && slots
                            .iter()
                            .all(|slot| update.declines.iter().any(|decline| decline.slot == *slot))
                    {
                        let changed = tx.execute("UPDATE proposal_state SET control_generation=(2*(SELECT COUNT(*) FROM proposal_declines d WHERE d.txid=proposal_state.txid)+(origin IS NOT NULL)) WHERE txid=?1 AND control_generation<(2*(SELECT COUNT(*) FROM proposal_declines d WHERE d.txid=proposal_state.txid)+(origin IS NOT NULL))",[key(&update.txid).as_slice()])?;
                        if changed != 0 {
                            self.retain_complete_control(tx, artifact, update.now)?;
                        }
                    }
                }
            } else {
                stage_controls(tx, update)?;
            }
        }
        Ok(())
    }

    /// Read bounded passive proofs for semantic validation against an admitted header.
    // The statement must outlive the rows iterator (edition 2021 tail temporaries).
    #[allow(clippy::let_and_return)]
    pub fn staged_proposal_controls(
        &self,
        txid: &Txid,
    ) -> Result<Vec<StagedProposalControl>, LedgerError> {
        self.ensure_usable()?;
        let mut query=self.store.connection.prepare("SELECT slot,kind,proof,terms_id,header_digest FROM proposal_orphans WHERE txid=?1 ORDER BY kind,slot LIMIT 40")?;
        let result = query
            .query_map([key(txid).as_slice()], |row| {
                let slot = row.get(0)?;
                let kind: u8 = row.get(1)?;
                let proof = row.get(2)?;
                if kind == 1 {
                    Ok(StagedProposalControl::Decline(DeclineProof { slot, proof }))
                } else {
                    Ok(StagedProposalControl::Origin {
                        slot,
                        terms: OriginTerms {
                            proof,
                            terms_id: row
                                .get::<_, Vec<u8>>(3)?
                                .try_into()
                                .map_err(|_| rusqlite::Error::InvalidQuery)?,
                            header_digest: row
                                .get::<_, Vec<u8>>(4)?
                                .try_into()
                                .map_err(|_| rusqlite::Error::InvalidQuery)?,
                        },
                    })
                }
            })?
            .collect::<Result<_, _>>()
            .map_err(|_| LedgerError::Io);
        result
    }

    /// Check semantic-deduplicated passive capacity including the pending batch.
    pub fn can_stage_proposal_controls(
        &self,
        update: &ProposalControlUpdate,
        pending: &[ProposalControlUpdate],
    ) -> Result<bool, LedgerError> {
        self.ensure_usable()?;
        let mut counts = std::collections::BTreeMap::<u8, usize>::new();
        let mut semantic = BTreeSet::new();
        let mut bytes = 0usize;
        let mut query=self.store.connection.prepare("SELECT txid,slot,kind,length(proof) FROM proposal_orphans WHERE first_received>?1 LIMIT 257")?;
        let rows = query
            .query_map([update.now.saturating_sub(60 * 24 * 60 * 60)], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, u8>(1)?,
                    row.get::<_, u8>(2)?,
                    row.get::<_, usize>(3)?,
                ))
            })?;
        for row in rows {
            let (id, slot, kind, size) = row?;
            semantic.insert((id, slot, kind));
            *counts.entry(slot).or_default() += 1;
            bytes = bytes.saturating_add(size + 128);
        }
        for item in pending.iter().chain(std::iter::once(update)) {
            if self.holds_motion(&item.txid)? {
                continue;
            }
            if let Some(origin) = &item.origin {
                if semantic.insert((key(&item.txid).to_vec(), item.origin_slot, 0)) {
                    *counts.entry(item.origin_slot).or_default() += 1;
                    bytes = bytes.saturating_add(origin.proof.len() + 128);
                }
            }
            for decline in &item.declines {
                if semantic.insert((key(&item.txid).to_vec(), decline.slot, 1)) {
                    *counts.entry(decline.slot).or_default() += 1;
                    bytes = bytes.saturating_add(decline.proof.len() + 128);
                }
            }
        }
        Ok(semantic.len() <= MAX_ORPHAN_RECORDS
            && bytes <= MAX_ORPHAN_BYTES
            && counts
                .values()
                .all(|count| *count <= MAX_ORPHANS_PER_SIGNER))
    }

    /// Read immutable exact authorization from the validated lease-local journal index.
    pub fn exact_authorization(
        &self,
        txid: &Txid,
    ) -> Result<Option<ExactAuthorization>, LedgerError> {
        self.with_journal_index(|index| Ok(index.authorization(txid).cloned()))
    }

    pub(super) fn checked_local_authorization(
        &self,
        record: &ExactAuthorization,
    ) -> Result<ExactAuthorization, LedgerError> {
        let mut canonical = record.clone();
        canonical.outpoints.sort_unstable();
        canonical.outpoints.dedup();
        if canonical.outpoints.len() != record.outpoints.len() {
            return Err(LedgerError::ContextMismatch);
        }
        let record = &canonical;
        // S17: every local F1 path passes here; settled history takes none.
        if self.is_settled(&record.txid)? {
            return Err(LedgerError::ProposalClosed);
        }
        if !record.recovered {
            self.ensure_admission_ready(&record.txid)?;
        }
        if record.outpoints.is_empty() {
            return Err(LedgerError::ContextMismatch);
        }
        if let Some(state) = self.proposal_lifecycle(&record.txid)? {
            if !record.recovered && (state.local_declined || state.closed() || state.discarded) {
                return Err(LedgerError::ProposalClosed);
            }
            if !record.recovered
                && (state.incarnation != record.incarnation
                    || state.origin.as_ref().map(|o| o.terms_id) != record.terms_id)
            {
                return Err(LedgerError::StaleProposal);
            }
        }
        Ok(canonical)
    }

    /// F1: preserve immutable exact review evidence before invoking the signer.
    pub fn f1_authorize_exact(&mut self, record: &ExactAuthorization) -> Result<(), LedgerError> {
        self.check_durable()?;
        let canonical = self.checked_local_authorization(record)?;
        let record = &canonical;
        if let Some(old) = self.exact_authorization(&record.txid)? {
            let mut expected = record.clone();
            expected.state = old.state;
            if old == expected && old.state != LatchState::Released {
                if old.state == LatchState::Signing {
                    self.reserve_journal_records(&[])?;
                }
                return Ok(());
            }
            if !crate::store::proposal_journal::authorization_follows(&old, record) {
                return Err(LedgerError::ContextMismatch);
            }
        }
        if record.recovered {
            let evidence = Record::Authorization(ExactAuthorization {
                state: LatchState::Signed,
                ..record.clone()
            });
            self.reserve_journal_records(&[evidence.clone()])?;
            self.append_journal_payload(&evidence.encode().ok_or(LedgerError::Capacity)?)?;
            return Ok(());
        }
        if self.holds_motion(&record.txid)? {
            self.reserve_local_action_sql(
                &record.txid,
                super::admission::LOCAL_ACTION_SQL_RESERVE,
            )?;
        }
        let signing_authority = ExactAuthorization {
            state: LatchState::Signing,
            ..record.clone()
        };
        let signing = Record::Authorization(signing_authority);
        let signed = Record::Authorization(ExactAuthorization {
            state: LatchState::Signed,
            ..record.clone()
        });
        self.reserve_journal_records(&[signing.clone(), signed])?;
        self.append_journal_payload(&signing.encode().ok_or(LedgerError::Capacity)?)?;
        Cut::AfterSigningLatched.reached();
        Ok(())
    }

    /// Reserve the proposed frames and each outstanding signed authorization.
    pub(in crate::store) fn reserve_journal_records(
        &self,
        new: &[Record],
    ) -> Result<(), LedgerError> {
        self.check_durable()?;
        self.with_journal_index(|index| {
            let mut projected = index.preview(new);
            let mut written = index.journal_bytes();
            for record in new {
                written = written
                    .checked_add(
                        crate::store::proposal_journal::JournalIndex::frame_size(record)
                            .ok_or(LedgerError::Capacity)?,
                    )
                    .ok_or(LedgerError::Capacity)?;
                projected
                    .absorb(record.clone())
                    .ok_or(LedgerError::ContextMismatch)?;
                if written
                    .checked_add(projected.pending_completion_bytes)
                    .and_then(|n| n.checked_add(projected.fixed_acts.reserved))
                    .and_then(|n| n.checked_add(projected.signing_delivery.reserved))
                    .and_then(|n| n.checked_add(projected.admission.reserved))
                    .and_then(|n| n.checked_add(projected.tally_notice_reserved()))
                    .is_none_or(|n| n > self.log_capacity)
                {
                    return Err(LedgerError::Capacity);
                }
            }
            if written
                .checked_add(projected.pending_completion_bytes)
                .and_then(|n| n.checked_add(projected.fixed_acts.reserved))
                .and_then(|n| n.checked_add(projected.signing_delivery.reserved))
                .and_then(|n| n.checked_add(projected.admission.reserved))
                .and_then(|n| n.checked_add(projected.tally_notice_reserved()))
                .is_none_or(|n| n > self.log_capacity)
            {
                return Err(LedgerError::Capacity);
            }
            Ok(())
        })
    }

    pub(super) fn append_lifecycle_records(
        &mut self,
        records: &[LifecycleJournal],
    ) -> Result<Vec<LifecycleJournal>, LedgerError> {
        if records.is_empty() {
            return Ok(Vec::new());
        }
        // S17: no lifecycle fact is recorded for settled history.
        if self.with_journal_index(|index| {
            Ok(records
                .iter()
                .filter_map(LifecycleJournal::txid)
                .any(|txid| index.settlement.is_settled(&txid)))
        })? {
            return Err(LedgerError::ProposalClosed);
        }
        let records = self.record_notice_decisions(records)?;
        let protected = self.with_journal_index(|index| {
            let mut credits = index.admission.clone();
            records
                .iter()
                .map(|record| {
                    let raw = Record::Lifecycle(record.clone());
                    if let Some(txid) = raw.admission_effect_txid() {
                        if let Some(ticket) = credits.primary_by_txid.get(&txid).copied() {
                            let wrapped = Record::AdmissionEffect {
                                ticket,
                                record: Box::new(raw.clone()),
                            };
                            let bytes =
                                crate::store::proposal_journal::JournalIndex::frame_size(&wrapped)
                                    .ok_or(LedgerError::Capacity)?;
                            if credits.effect(ticket, txid, bytes).is_some() {
                                return Ok(wrapped);
                            }
                        }
                    }
                    Ok(raw)
                })
                .collect::<Result<Vec<_>, LedgerError>>()
        })?;
        self.reserve_journal_records(&protected)?;
        for record in &protected {
            if let Err(error) =
                self.append_journal_payload(&record.encode().ok_or(LedgerError::Capacity)?)
            {
                self.require_reopen();
                return Err(error);
            }
        }
        #[cfg(any(test, feature = "test-support"))]
        if records.iter().any(|r| {
            matches!(
                r,
                LifecycleJournal::Closure { .. } | LifecycleJournal::ClosureRecorded { .. }
            )
        }) {
            crate::table::cut::Cut::FixedClosureJournal.reached();
        }
        Ok(records)
    }

    /// Pin closure notice identity before the protected append, while this
    /// owner holds the exclusive lease. SQL visibility is consulted once only.
    fn record_notice_decisions(
        &self,
        records: &[LifecycleJournal],
    ) -> Result<Vec<LifecycleJournal>, LedgerError> {
        let mut allocated = std::collections::BTreeMap::new();
        let mut high_water = 0u64;
        records.iter().map(|record| {
            let LifecycleJournal::Closure { txid, cause } = record else {
                return Ok(record.clone());
            };
            let (existing, floor) = self.with_journal_index(|i| {
                Ok((i.lifecycle.notice_for(txid, *cause), i.lifecycle.notice_high_water()))
            })?;
            let notice = if let Some(sequence) = existing.or_else(|| allocated.get(txid).copied()) {
                Some(sequence)
            } else {
                let eligible: bool = self.store.connection.query_row(
                    "SELECT EXISTS(SELECT 1 FROM proposal_state WHERE txid=?1 AND locally_live=1 AND chain_own_present=0)",
                    [txid.as_slice()], |row| row.get(0),
                )?;
                if eligible {
                    high_water = high_water.max(floor).checked_add(1)
                        .filter(|n| *n <= i64::MAX as u64).ok_or(LedgerError::Capacity)?;
                    allocated.insert(*txid, high_water);
                    Some(high_water)
                } else {
                    None
                }
            };
            Ok(LifecycleJournal::ClosureRecorded { txid: *txid, cause: *cause, notice })
        }).collect()
    }

    pub(super) fn commit_lifecycle_records(
        &mut self,
        records: &[LifecycleJournal],
    ) -> Result<(), LedgerError> {
        if records.is_empty() {
            return Ok(());
        }
        let records = self.append_lifecycle_records(records)?;
        #[cfg(any(test, feature = "test-support"))]
        if records
            .iter()
            .any(|r| matches!(r, LifecycleJournal::Discard { .. }))
        {
            crate::table::cut::Cut::FixedDiscardJournal.reached();
        }
        let sequence = self.log_length()?;
        let result = self.transaction(|tx| {
            for record in &records {
                apply_record(tx, record)?;
            }
            self.record_log_length(tx, sequence)
        });
        if result.is_err() {
            self.require_reopen();
            return Err(LedgerError::ReopenRequired);
        }
        result
    }

    pub(super) fn replay_proposal_journal(&mut self) -> Result<(), LedgerError> {
        // Ledger::open has already authenticated the checkpoint and its tail, or
        // folded the full raw journal into the same index.
        let (records, authorizations, sequence, notice_floor, snapshot) =
            self.with_journal_index(|index| {
                Ok((
                    index.lifecycle.records(),
                    index
                        .authorizations
                        .values()
                        .map(|history| history.current.clone())
                        .collect::<Vec<_>>(),
                    index.next_sequence - 1,
                    index.lifecycle.notice_high_water(),
                    index.lifecycle.snapshot(),
                ))
            })?;
        if records.is_empty()
            && authorizations.is_empty()
            && snapshot.proposals.is_empty()
            && notice_floor == 0
        {
            return Ok(());
        }
        self.transaction(|tx| {
            for record in &records {apply_record(tx,record)?;}
            for authorization in &authorizations {
                ensure_state(tx,&key(&authorization.txid))?;
                tx.execute("UPDATE proposal_state SET discarded=CASE WHEN incarnation<?2 THEN 0 ELSE discarded END,incarnation=MAX(incarnation,?2),locally_live=1 WHERE txid=?1",params![key(&authorization.txid).as_slice(),number(authorization.incarnation)?])?;
            }
            for (txid,state) in &snapshot.proposals {
                ensure_state(tx,txid)?;
                tx.execute("UPDATE proposal_state SET generation=MAX(generation,?2),revision=MAX(revision,?3),incarnation=MAX(incarnation,?4) WHERE txid=?1",
                    params![txid.as_slice(),number(state.generation)?,number(state.revision)?,number(state.incarnation)?])?;
            }
            if notice_floor>0 {
                let changed=tx.execute("UPDATE sqlite_sequence SET seq=MAX(seq,?1) WHERE name='proposal_notices'",[number(notice_floor)?])?;
                if changed==0 {tx.execute("INSERT INTO sqlite_sequence(name,seq) VALUES('proposal_notices',?1)",[number(notice_floor)?])?;}
            }
            self.record_log_length(tx,sequence)
        })
    }

    /// Read durable lifecycle facts and at most one decline per seat.
    pub fn proposal_lifecycle(
        &self,
        txid: &Txid,
    ) -> Result<Option<ProposalLifecycle>, LedgerError> {
        self.ensure_usable()?;
        let mut result=self.store.connection.query_row("SELECT incarnation,generation,origin,terms_id,local_declined,closed_declines,dispatch_paused,pause_generation,quorum_complete,own_cells,own_complete,observed_broadcast,locally_live,discarded,header_digest,chain_suppressed,chain_confirmed_conflict,chain_own_present,broadcast_attempted,is_transaction,local_stopped FROM proposal_state WHERE txid=?1",[key(txid).as_slice()],|row| {
            let proof: Option<Vec<u8>> = row.get(2)?;
            let terms_id: Option<Vec<u8>> = row.get(3)?;
            let origin = match (proof, terms_id) {
                (Some(proof), Some(id)) => Some(OriginTerms { proof, terms_id: id.try_into().map_err(|_|rusqlite::Error::InvalidQuery)?, header_digest: row.get::<_,Vec<u8>>(14)?.try_into().map_err(|_|rusqlite::Error::InvalidQuery)? }),
                (None, None) => None,
                _ => return Err(rusqlite::Error::InvalidQuery),
            };
            Ok(ProposalLifecycle {is_transaction:row.get(19)?,admission_ready:true,txid:*txid,incarnation:row.get(0)?,generation:row.get(1)?,origin,local_declined:row.get(4)?,closed_by_declines:row.get(5)?,dispatch_paused:row.get(6)?,dispatch_pause_generation:row.get(7)?,quorum_complete:row.get(8)?,own_cells:row.get(9)?,own_complete:row.get(10)?,observed_broadcast:row.get(11)?,broadcast_attempted:row.get(18)?,locally_live:row.get(12)?,discarded:row.get(13)?,chain_suppressed:row.get(15)?,chain_confirmed_conflict:row.get(16)?,chain_own_present:row.get(17)?,declines:vec![],local_stopped:row.get(20)?})
        }).optional()?;
        if let Some(state) = &mut result {
            state.admission_ready = self.with_journal_index(|i| {
                Ok(i.admission
                    .primary_by_txid
                    .get(&key(txid))
                    .and_then(|id| i.admission.get(id))
                    .is_none_or(|e| e.phase == crate::store::orderings::admission::Phase::Applied))
            })?;
            let mut query = self
                .store
                .connection
                .prepare(
                    "SELECT slot,proof FROM proposal_declines WHERE txid=?1 ORDER BY slot LIMIT 20",
                )?;
            state.declines = query
                .query_map([key(txid).as_slice()], |row| {
                    Ok(DeclineProof {
                        slot: row.get(0)?,
                        proof: row.get(1)?,
                    })
                })?
                .collect::<Result<_, _>>()?;
        }
        Ok(result)
    }

    /// Fence immutable transaction identity and private preparation in one recoverable ordering.
    pub fn prepare_motion_with_origin(
        &mut self,
        header: &Header,
        psbt: &[u8],
        terms: &OriginTerms,
    ) -> Result<Adopted, LedgerError> {
        self.check_durable()?;
        validate_terms(terms)?;
        if self.is_settled(&header.txid)? {
            return Err(LedgerError::ProposalClosed);
        }
        let parsed = bitcoin::Psbt::deserialize(psbt).map_err(|_| LedgerError::ContextMismatch)?;
        if parsed.unsigned_tx.compute_txid() != header.txid
            || crate::table::proposal_lifecycle::header_digest_for_profile(
                header,
                self.current_configuration_id()?,
            )
            .map_err(|_| LedgerError::ContextMismatch)?
                != terms.header_digest
        {
            return Err(LedgerError::ContextMismatch);
        }
        let state = self.proposal_lifecycle(&header.txid)?;
        let held = self.motion(&header.txid)?;
        if let Some(state) = &state {
            if state.local_declined || state.closed() {
                return Err(LedgerError::ProposalClosed);
            }
            if state.origin.as_ref().is_some_and(|old| {
                old.terms_id != terms.terms_id || old.header_digest != terms.header_digest
            }) {
                return Err(LedgerError::ContextMismatch);
            }
            if held.is_some() && state.origin.is_none() {
                return Err(LedgerError::ProposalIneligible);
            }
        }
        let records = if state.as_ref().is_some_and(|s| s.origin.is_some()) {
            vec![]
        } else {
            vec![LifecycleJournal::Origin {
                txid: key(&header.txid),
                terms: terms.clone(),
            }]
        };
        let records = self.append_lifecycle_records(&records)?;
        let sequence = self.log_length()?;
        let result = self.transaction(|tx| {
            let adopted = Self::sight(tx, header, psbt, FirstSeenFrom::Mine)?;
            for record in &records {
                apply_record(tx, record)?;
            }
            self.record_log_length(tx, sequence)?;
            Ok(adopted)
        });
        if result.is_err() && !records.is_empty() {
            self.require_reopen();
            return Err(LedgerError::ReopenRequired);
        }
        result
    }

    /// Pin independently verified immutable origin terms to the admitted header.
    pub fn pin_proposal_origin(
        &mut self,
        txid: &Txid,
        terms: &OriginTerms,
    ) -> Result<ProposalLifecycle, LedgerError> {
        validate_terms(terms)?;
        let motion = self.motion(txid)?.ok_or(LedgerError::NoSuchMotion)?;
        if crate::table::proposal_lifecycle::header_digest_for_profile(
            &motion.header,
            self.current_configuration_id()?,
        )
        .map_err(|_| LedgerError::ContextMismatch)?
            != terms.header_digest
        {
            return Err(LedgerError::ContextMismatch);
        }
        let state = self
            .proposal_lifecycle(txid)?
            .ok_or(LedgerError::NoSuchMotion)?;
        if state.origin.as_ref().is_some_and(|old| {
            old.terms_id != terms.terms_id || old.header_digest != terms.header_digest
        }) {
            return Err(LedgerError::ContextMismatch);
        }
        if state.origin.is_none() {
            if self.has_signing_intent(txid)
                && !self
                    .exact_authorization(txid)?
                    .is_some_and(|a| a.recovered && a.terms_id.is_none())
            {
                return Err(LedgerError::ProposalIneligible);
            }
            self.commit_lifecycle_records(&[LifecycleJournal::Origin {
                txid: key(txid),
                terms: terms.clone(),
            }])?;
        }
        self.proposal_lifecycle(txid)?
            .ok_or(LedgerError::NoSuchMotion)
    }

    /// Fence dispatch after fresh confirmed conflict evidence.
    pub fn pause_dispatch(
        &mut self,
        txid: &Txid,
        anchor: [u8; 32],
    ) -> Result<ProposalLifecycle, LedgerError> {
        let state = self
            .proposal_lifecycle(txid)?
            .ok_or(LedgerError::NoSuchMotion)?;
        let same = self
            .store
            .connection
            .query_row(
                "SELECT dispatch_paused=1 AND pause_anchor=?2 FROM proposal_state WHERE txid=?1",
                params![key(txid).as_slice(), anchor.as_slice()],
                |row| row.get::<_, bool>(0),
            )?;
        if !same {
            self.commit_lifecycle_records(&[LifecycleJournal::DispatchPause {
                txid: key(txid),
                generation: state
                    .dispatch_pause_generation
                    .checked_add(1)
                    .ok_or(LedgerError::Capacity)?,
                paused: true,
                anchor,
            }])?;
        }
        self.proposal_lifecycle(txid)?
            .ok_or(LedgerError::NoSuchMotion)
    }

    /// Record explicit resumption only for the reviewed pause and lifecycle generations.
    pub fn resume_dispatch(
        &mut self,
        txid: &Txid,
        expected_pause_generation: u64,
        expected_lifecycle_generation: u64,
    ) -> Result<ProposalLifecycle, LedgerError> {
        let state = self
            .proposal_lifecycle(txid)?
            .ok_or(LedgerError::NoSuchMotion)?;
        if state.generation != expected_lifecycle_generation
            || state.dispatch_pause_generation != expected_pause_generation
        {
            return Err(LedgerError::StaleProposal);
        }
        if !state.permits_signing() {
            return Err(LedgerError::ProposalClosed);
        }
        if state.dispatch_paused {
            self.commit_lifecycle_records(&[LifecycleJournal::DispatchPause {
                txid: key(txid),
                generation: expected_pause_generation
                    .checked_add(1)
                    .ok_or(LedgerError::Capacity)?,
                paused: false,
                anchor: [0; 32],
            }])?;
        }
        self.proposal_lifecycle(txid)?
            .ok_or(LedgerError::NoSuchMotion)
    }

    /// Resume once for a durable operation ID bound to this exact pause and review.
    #[allow(clippy::too_many_arguments)]
    pub fn resume_dispatch_with_operation(
        &mut self,
        txid: &Txid,
        expected_pause_generation: u64,
        expected_lifecycle_generation: u64,
        operation_id: [u8; 32],
        review_commitment: [u8; 32],
    ) -> Result<ProposalLifecycle, LedgerError> {
        let receipt = self.with_journal_index(|index| Ok(index.lifecycle.resume(&operation_id)))?;
        let state = self
            .proposal_lifecycle(txid)?
            .ok_or(LedgerError::NoSuchMotion)?;
        if let Some(receipt) = receipt {
            if receipt.txid != key(txid)
                || receipt.pause_generation != expected_pause_generation
                || receipt.review_commitment != review_commitment
                || state.dispatch_pause_generation != receipt.pause_generation.saturating_add(1)
                || state.dispatch_paused
                || state.generation != expected_lifecycle_generation
            {
                return Err(LedgerError::StaleProposal);
            }
            return Ok(state);
        }
        if state.generation != expected_lifecycle_generation
            || state.dispatch_pause_generation != expected_pause_generation
            || !state.dispatch_paused
        {
            return Err(LedgerError::StaleProposal);
        }
        if !state.permits_signing() {
            return Err(LedgerError::ProposalClosed);
        }
        self.commit_lifecycle_records(&[
            LifecycleJournal::DispatchPause {
                txid: key(txid),
                generation: expected_pause_generation
                    .checked_add(1)
                    .ok_or(LedgerError::Capacity)?,
                paused: false,
                anchor: [0; 32],
            },
            LifecycleJournal::ResumeOperation {
                operation_id,
                txid: key(txid),
                pause_generation: expected_pause_generation,
                review_commitment,
            },
        ])?;
        self.proposal_lifecycle(txid)?
            .ok_or(LedgerError::NoSuchMotion)
    }

    /// Preserve that actual execution was observed, independently of later eviction.
    pub fn record_observed_proposal(&mut self, txid: &Txid) -> Result<(), LedgerError> {
        if !self
            .proposal_lifecycle(txid)?
            .ok_or(LedgerError::NoSuchMotion)?
            .observed_broadcast
        {
            self.commit_lifecycle_records(&[LifecycleJournal::Observed { txid: key(txid) }])?;
        }
        Ok(())
    }

    /// Mark a locally relevant proposal as eligible for closure notices.
    pub fn mark_proposal_live(&mut self, txid: &Txid) -> Result<(), LedgerError> {
        self.transaction(|tx| {
            tx.execute(
                "UPDATE proposal_state SET locally_live=1 WHERE txid=?1 AND locally_live=0",
                [key(txid).as_slice()],
            )?;
            Ok(())
        })
    }

    /// Durably acknowledge only the supplied existing notice high water.
    pub fn acknowledge_proposal_closures(&mut self, high_water: u64) -> Result<(), LedgerError> {
        let summary = self.proposal_closure_notices()?;
        if high_water > summary.high_water {
            return Err(LedgerError::StaleProposal);
        }
        let ack: u64 = self
            .store
            .connection
            .query_row(
                "SELECT notices_ack FROM proposal_policy WHERE singleton=1",
                [],
                |row| row.get(0),
            )?;
        if high_water > ack {
            self.commit_lifecycle_records(&[LifecycleJournal::NoticeAcknowledged { high_water }])?;
        }
        Ok(())
    }

    /// Read bounded unacknowledged notices and aggregate count.
    pub fn proposal_closure_notices(&self) -> Result<ClosureNoticeSummary, LedgerError> {
        self.ensure_usable()?;
        let (total_unacknowledged,high_water)=self.store.connection.query_row("SELECT COUNT(CASE WHEN sequence>(SELECT notices_ack FROM proposal_policy WHERE singleton=1) THEN 1 END),COALESCE(MAX(sequence),0) FROM proposal_notices",[],|row|Ok((row.get(0)?,row.get(1)?)))?;
        let mut query=self.store.connection.prepare("SELECT sequence,txid,cause FROM proposal_notices WHERE sequence>(SELECT notices_ack FROM proposal_policy WHERE singleton=1) ORDER BY sequence DESC LIMIT 8")?;
        let raw = query
            .query_map([], |row| {
                Ok((
                    row.get::<_, u64>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, u8>(2)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let recent = raw
            .into_iter()
            .map(|(sequence, id, cause)| {
                Ok(ClosureNotice {
                    sequence,
                    txid: decode_txid(&id).ok_or(LedgerError::Io)?,
                    cause: match cause {
                        0 => ClosureCause::Declines,
                        _ => return Err(LedgerError::ContextMismatch),
                    },
                })
            })
            .collect::<Result<_, LedgerError>>()?;
        Ok(ClosureNoticeSummary {
            total_unacknowledged,
            high_water,
            recent,
        })
    }

    /// Persist compact independently verified payment and signature facts.
    pub fn update_motion_index(&mut self, index: &MotionIndexUpdate) -> Result<(), LedgerError> {
        self.check_durable()?;
        // S17: display backfill for settled history is a no-op, so a view that
        // races the cleanup turn does not fail its whole projection.
        if self.is_settled(&index.txid)? {
            return Ok(());
        }
        let changes = index_changes(&self.store.connection, index)?;
        let before = self.log_length()?;
        let result = (|| {
            let state = self
                .proposal_lifecycle(&index.txid)?
                .ok_or(LedgerError::NoSuchMotion)?;
            let recovery = if let Some(record) = &index.recovered_authorization {
                if record.txid != index.txid || !record.recovered {
                    return Err(LedgerError::ContextMismatch);
                }
                self.exact_authorization(&record.txid)?
                    .is_none()
                    .then_some(record)
            } else {
                None
            };
            let records = if index.quorum_complete && !state.quorum_complete {
                vec![LifecycleJournal::Quorum {
                    txid: key(&index.txid),
                }]
            } else {
                vec![]
            };
            if !changes.any() && recovery.is_none() && records.is_empty() {
                return Ok(());
            }
            if let Some(record) = recovery {
                self.f1_authorize_exact(record)?;
            }
            let records = self.append_lifecycle_records(&records)?;
            let sequence = self.log_length()?;
            self.transaction(|tx| {
                for record in &records {
                    apply_record(tx, record)?;
                }
                apply_index(tx, index)?;
                self.record_log_length(tx, sequence)
            })
        })();
        if result.is_err() && self.log_length().is_ok_and(|after| after > before) {
            self.require_reopen();
            return Err(LedgerError::ReopenRequired);
        }
        result
    }

    /// Acknowledge an independent detail-verification attempt, including unsupported presentation.
    pub fn mark_proposal_details_checked(&mut self, txid: &Txid) -> Result<(), LedgerError> {
        self.check_durable()?;
        let dirty: bool = self
            .store
            .connection
            .query_row(
                "SELECT dirty FROM proposal_state WHERE txid=?1",
                [key(txid).as_slice()],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or(false);
        if !dirty {
            return Ok(());
        }
        self.transaction(|tx| {
            tx.execute(
                "UPDATE proposal_state SET dirty=0,revision=revision+1 WHERE txid=?1 AND dirty=1",
                [key(txid).as_slice()],
            )?;
            Ok(())
        })
    }

    /// Read one stable bounded page without scanning transaction artifacts.
    pub fn motion_page(&self, request: &MotionPageRequest) -> Result<MotionPage, LedgerError> {
        self.query_motion_page(request, None, None)
    }

    /// Read one bounded page using current durable proposal state.
    pub fn motion_page_at(&self, request: &MotionPageRequest) -> Result<MotionPage, LedgerError> {
        self.query_motion_page(request, None, None)
    }

    /// Read around an exclusive stable anchor without retaining or rescanning
    /// the prefix in the host. A zero reverse anchor starts at the newest row.
    pub fn motion_window_at(
        &self,
        request: &MotionPageRequest,
        before: bool,
    ) -> Result<crate::store::proposals::MotionWindow, LedgerError> {
        let mut page = self.query_motion_page_ordered(request, None, None, before)?;
        if before {
            page.items.reverse();
        }
        let mut has_previous = false;
        let mut has_next = false;
        if let (Some(first), Some(last)) = (page.items.first(), page.items.last()) {
            let mut probe = request.clone();
            probe.limit = 1;
            probe.after_sequence = first.first_seen_sequence;
            has_previous = !self
                .query_motion_page_ordered(&probe, None, None, true)?
                .items
                .is_empty();
            probe.after_sequence = last.first_seen_sequence;
            has_next = !self
                .query_motion_page_ordered(&probe, None, None, false)?
                .items
                .is_empty();
        }
        Ok(crate::store::proposals::MotionWindow {
            items: page.items,
            has_previous,
            has_next,
        })
    }

    /// Read one compact proposal row without loading its PSBT.
    pub fn motion_summary(&self, txid: &Txid) -> Result<Option<MotionSummary>, LedgerError> {
        Ok(self
            .query_motion_page(
                &MotionPageRequest {
                    limit: 1,
                    ..Default::default()
                },
                None,
                Some(txid),
            )?
            .items
            .into_iter()
            .next())
    }

    /// Read one stable bounded page sharing any verified original input.
    pub fn overlapping_motion_page(
        &self,
        inputs: &[OutPoint],
        request: &MotionPageRequest,
    ) -> Result<MotionPage, LedgerError> {
        if inputs.len() > 112 {
            return Err(LedgerError::Capacity);
        }
        if inputs.is_empty() {
            return Ok(MotionPage {
                items: vec![],
                next_sequence: None,
            });
        }
        self.query_motion_page(request, Some(inputs), None)
    }

    /// Track list membership and ordering in the same SQLite transaction as each projection.
    /// A reopened ledger has a new owner and starts a fresh sequence.
    pub(super) fn init_proposal_collection(&self) -> Result<(), LedgerError> {
        let bucket = |row: &str| {
            format!(
                "CASE WHEN {row}.discarded!=0 THEN 0 WHEN {row}.dismissed=1 THEN 2
             WHEN {row}.local_declined=0 AND {row}.closed_declines=0 AND {row}.local_stopped=0
               AND {row}.chain_suppressed=0 AND {row}.chain_own_present=0 AND {row}.is_transaction=1
             THEN 1 ELSE 0 END"
            )
        };
        let old = bucket("OLD");
        let new = bucket("NEW");
        self.store.connection.execute_batch(&format!(
            "CREATE TEMP TABLE journal_settled(txid BLOB PRIMARY KEY NOT NULL) WITHOUT ROWID;
             CREATE TEMP TABLE proposal_collection(bucket INTEGER PRIMARY KEY, revision INTEGER NOT NULL);
             INSERT INTO proposal_collection VALUES(0,0),(1,0),(2,0);
             CREATE TEMP TRIGGER collection_insert AFTER INSERT ON main.proposal_state
               WHEN ({new})!=0 AND NOT EXISTS(SELECT 1 FROM journal_settled WHERE txid=NEW.txid)
               BEGIN UPDATE proposal_collection SET revision=revision+1 WHERE bucket IN (0,({new})); END;
             CREATE TEMP TRIGGER collection_remove AFTER DELETE ON main.proposal_state
               WHEN ({old})!=0 AND NOT EXISTS(SELECT 1 FROM journal_settled WHERE txid=OLD.txid)
               BEGIN UPDATE proposal_collection SET revision=revision+1 WHERE bucket IN (0,({old})); END;
             CREATE TEMP TRIGGER collection_change AFTER UPDATE OF discarded,dismissed,local_declined,
               closed_declines,local_stopped,chain_suppressed,chain_own_present,is_transaction,sequence ON main.proposal_state
               WHEN (({old})!=({new}) OR (({new})!=0 AND OLD.sequence!=NEW.sequence))
                 AND NOT EXISTS(SELECT 1 FROM journal_settled WHERE txid=NEW.txid)
               BEGIN UPDATE proposal_collection SET revision=revision+1 WHERE bucket IN (0,({old}),({new})); END;
             CREATE TEMP TRIGGER collection_settle AFTER INSERT ON journal_settled
               WHEN EXISTS(SELECT 1 FROM proposal_state s WHERE s.txid=NEW.txid AND ({visible})!=0)
               BEGIN UPDATE proposal_collection SET revision=revision+1 WHERE bucket=0 OR bucket=(SELECT {visible} FROM proposal_state s WHERE s.txid=NEW.txid); END;",
            visible = bucket("s")
        )).map_err(|_| LedgerError::Io)
    }

    pub(crate) fn proposal_collection_revision(&self) -> Result<u64, LedgerError> {
        self.collection_revision(0)
    }

    pub(crate) fn proposal_window_revision(&self, dismissed: bool) -> Result<u64, LedgerError> {
        self.collection_revision(if dismissed { 2 } else { 1 })
    }

    fn collection_revision(&self, bucket: i32) -> Result<u64, LedgerError> {
        self.ensure_usable()?;
        self.store
            .connection
            .query_row(
                "SELECT revision FROM temp.proposal_collection WHERE bucket=?1",
                [bucket],
                |r| r.get(0),
            )
            .map_err(|_| LedgerError::Io)
    }

    fn query_motion_page(
        &self,
        request: &MotionPageRequest,
        inputs: Option<&[OutPoint]>,
        only: Option<&Txid>,
    ) -> Result<MotionPage, LedgerError> {
        self.query_motion_page_ordered(request, inputs, only, false)
    }

    fn query_motion_page_ordered(
        &self,
        request: &MotionPageRequest,
        inputs: Option<&[OutPoint]>,
        only: Option<&Txid>,
        before: bool,
    ) -> Result<MotionPage, LedgerError> {
        self.ensure_usable()?;
        if request.limit == 0
            || request.limit > MAX_PROPOSAL_PAGE
            || request.search.as_ref().is_some_and(|q| q.len() > 256)
        {
            return Err(LedgerError::Capacity);
        }
        let display_only = matches!(
            request.filter,
            MotionFilter::DisplayActive | MotionFilter::DisplayNeedsAttention
        );
        let filter_kind = match request.filter {
            MotionFilter::DisplayActive => MotionFilter::Active,
            MotionFilter::DisplayNeedsAttention => MotionFilter::NeedsAttention,
            other => other,
        };
        let filter=match filter_kind {
            MotionFilter::DisplayActive|MotionFilter::DisplayNeedsAttention=>unreachable!("display filter normalized"),
            MotionFilter::Dismissed=>"s.dismissed=1",
            MotionFilter::All=>"1",
            MotionFilter::NeedsAttention=>"s.local_declined=0 AND s.closed_declines=0 AND s.local_stopped=0 AND s.chain_suppressed=0 AND s.chain_own_present=0 AND NOT EXISTS(SELECT 1 FROM temp.journal_musig2 j WHERE j.txid=s.txid AND j.fenced=1) AND (EXISTS(SELECT 1 FROM temp.journal_musig2 j WHERE j.txid=s.txid AND j.attention=1) OR EXISTS(SELECT 1 FROM musig2_status ms WHERE ms.txid=s.txid AND (ms.reason IN ('local_capacity','local_evidence_unavailable','public_evidence_unavailable') OR (ms.reason='local_marker_unavailable' AND s.quorum_complete=0))) OR s.dispatch_paused=1 OR ((s.quorum_complete=0 AND s.own_complete=0 AND NOT EXISTS(SELECT 1 FROM temp.journal_musig2 j WHERE j.txid=s.txid AND (j.approved=1 OR j.fenced=1)) AND s.is_transaction=1)))",
            MotionFilter::OverlapRisk=>"(s.local_declined=0 AND s.closed_declines=0 AND s.local_stopped=0 AND s.chain_suppressed=0 AND s.chain_own_present=0 AND s.is_transaction=1) OR s.own_cells=1 OR m.signed_by_me_at IS NOT NULL OR s.quorum_complete=1 OR EXISTS(SELECT 1 FROM temp.journal_authorizations a WHERE a.txid=s.txid)",
            MotionFilter::DispatchReady=>"s.local_declined=0 AND s.closed_declines=0 AND s.local_stopped=0 AND s.chain_suppressed=0 AND s.chain_own_present=0 AND s.quorum_complete=1 AND s.dispatch_paused=0 AND s.is_transaction=1",
            MotionFilter::Dirty=>"s.dirty=1",
            MotionFilter::Active=>"s.local_declined=0 AND s.closed_declines=0 AND s.local_stopped=0 AND s.chain_suppressed=0 AND s.chain_own_present=0",
            MotionFilter::NeedsReview=>"s.local_declined=0 AND s.closed_declines=0 AND s.local_stopped=0 AND s.chain_suppressed=0 AND s.chain_own_present=0 AND (s.quorum_complete=0 AND s.own_complete=0 AND NOT EXISTS(SELECT 1 FROM temp.journal_musig2 j WHERE j.txid=s.txid AND (j.approved=1 OR j.fenced=1)) AND s.is_transaction=1)",
        };
        let time_constraint = if matches!(
            filter_kind,
            MotionFilter::Active | MotionFilter::NeedsReview | MotionFilter::NeedsAttention
        ) {
            "AND s.is_transaction=1"
        } else {
            ""
        };
        let filter = if display_only {
            format!("({filter}) AND s.dismissed=0")
        } else {
            filter.to_owned()
        };
        let constraint = if let Some(inputs) = inputs {
            let encoded = inputs
                .iter()
                .map(|input| {
                    format!(
                        "X'{}'",
                        crate::socket::event::lower_hex(&encode_outpoint(input))
                    )
                })
                .collect::<Vec<_>>()
                .join(",");
            format!(" AND EXISTS(SELECT 1 FROM proposal_inputs i WHERE i.txid=s.txid AND i.outpoint IN ({encoded}))")
        } else if let Some(txid) = only {
            format!(
                " AND s.txid=X'{}'",
                crate::socket::event::lower_hex(&key(txid))
            )
        } else {
            String::new()
        };
        let (comparison, order) = if before { ("<", "DESC") } else { (">", "ASC") };
        let anchor = if before && request.after_sequence == 0 {
            i64::MAX
        } else {
            number(request.after_sequence)?
        };
        let mut query=self.store.connection.prepare(&format!("SELECT s.txid,s.sequence,s.revision,s.incarnation,m.intake_member,s.amount_sat,s.recipient,s.signatures,s.threshold,s.own_cells,s.own_complete,s.quorum_complete,s.details_available,s.dirty,s.summary FROM proposal_state s JOIN motions m ON m.txid=s.txid WHERE s.discarded=0 AND NOT EXISTS(SELECT 1 FROM temp.journal_settled j WHERE j.txid=s.txid) AND s.sequence{comparison}?1 AND ({filter}) {time_constraint} {constraint} AND (?3 IS NULL OR instr(lower(hex(s.txid)),lower(?3))>0 OR instr(lower(COALESCE(s.recipient,'')),lower(?3))>0) ORDER BY s.sequence {order} LIMIT ?2"))?;
        let rows = query
            .query_map(
                params![anchor, (request.limit + 1) as i64, request.search],
                |row| {
                    let id: Vec<u8> = row.get(0)?;
                    Ok(MotionSummary {
                        txid: decode_txid(&id).ok_or(rusqlite::Error::InvalidQuery)?,
                        first_seen_sequence: row.get(1)?,
                        revision: row.get(2)?,
                        incarnation: row.get(3)?,
                        proposer_slot: row.get(4)?,
                        amount_sat: row.get(5)?,
                        recipient: row.get(6)?,
                        signatures: row.get(7)?,
                        threshold: row.get(8)?,
                        own_cells: row.get(9)?,
                        own_complete: row.get(10)?,
                        quorum_complete: row.get(11)?,
                        details_available: row.get(12)?,
                        dirty: row.get(13)?,
                        summary: row.get(14)?,
                    })
                },
            )?;
        let mut items = rows
            .collect::<Result<Vec<_>, _>>()?;
        let has_more = items.len() > request.limit;
        items.truncate(request.limit);
        let next_sequence = has_more
            .then(|| items.last().map(|item| item.first_seen_sequence))
            .flatten();
        Ok(MotionPage {
            items,
            next_sequence,
        })
    }

    /// Read the bounded verified input index for one proposal.
    pub fn indexed_inputs(&self, txid: &Txid) -> Result<Vec<OutPoint>, LedgerError> {
        self.ensure_usable()?;
        let mut query = self
            .store
            .connection
            .prepare(
                "SELECT outpoint FROM proposal_inputs WHERE txid=?1 ORDER BY outpoint LIMIT 113",
            )?;
        let result = query
            .query_map([key(txid).as_slice()], |row| row.get::<_, Vec<u8>>(0))?
            .map(|row| decode_outpoint(&row.map_err(|_| LedgerError::Io)?).ok_or(LedgerError::Io))
            .collect::<Result<Vec<_>, _>>()?;
        if result.len() > 112 {
            return Err(LedgerError::Capacity);
        }
        Ok(result)
    }

    #[cfg(test)]
    /// Count currently actionable proposals from durable state.
    pub fn proposal_counts_at(&self, my_slot: u8) -> Result<ProposalCounts, LedgerError> {
        self.proposal_counts_filtered_at(my_slot, false)
    }

    /// Count only proposals shown in the normal user lists. Resource and coin
    /// reservations continue to use the unfiltered native counts.
    ///
    /// # Errors
    /// Returns a storage error if the projection cannot be read.
    pub fn display_proposal_counts_at(&self, my_slot: u8) -> Result<ProposalCounts, LedgerError> {
        self.proposal_counts_filtered_at(my_slot, true)
    }

    fn proposal_counts_filtered_at(
        &self,
        my_slot: u8,
        display: bool,
    ) -> Result<ProposalCounts, LedgerError> {
        self.ensure_usable()?;
        let visibility = if display {
            " AND NOT EXISTS(SELECT 1 FROM temp.journal_settled j WHERE j.txid=s.txid) AND s.dismissed=0"
        } else {
            " AND NOT EXISTS(SELECT 1 FROM temp.journal_settled j WHERE j.txid=s.txid)"
        };
        let (total,active,needs_review,needs_resume)=self.store.connection.query_row(&format!("SELECT COUNT(*),COALESCE(SUM(s.local_declined=0 AND s.closed_declines=0 AND s.local_stopped=0 AND s.chain_suppressed=0 AND s.chain_own_present=0 AND s.is_transaction=1),0),COALESCE(SUM(s.local_declined=0 AND s.closed_declines=0 AND s.local_stopped=0 AND s.chain_suppressed=0 AND s.chain_own_present=0 AND s.is_transaction=1 AND (s.quorum_complete=0 AND s.own_complete=0 AND NOT EXISTS(SELECT 1 FROM temp.journal_musig2 j WHERE j.txid=s.txid AND (j.approved=1 OR j.fenced=1)) AND s.is_transaction=1)),0),COALESCE(SUM(s.local_declined=0 AND s.closed_declines=0 AND s.local_stopped=0 AND s.chain_suppressed=0 AND s.chain_own_present=0 AND s.is_transaction=1 AND s.dispatch_paused=1 AND (s.own_complete=1 OR s.quorum_complete=1 OR EXISTS(SELECT 1 FROM temp.journal_musig2 j WHERE j.txid=s.txid AND j.approved=1 AND j.fenced=0))),0) FROM proposal_state s JOIN motions m ON m.txid=s.txid WHERE s.discarded=0{visibility}"),[],|row|Ok((row.get(0)?,row.get(1)?,row.get::<_,u64>(2)?,row.get::<_,u64>(3)?)))?;
        let musig2_attention:u64=self.store.connection.query_row(&format!("SELECT COUNT(*) FROM proposal_state s JOIN temp.journal_musig2 j ON j.txid=s.txid WHERE s.discarded=0 AND s.local_declined=0 AND s.closed_declines=0 AND s.local_stopped=0 AND s.chain_suppressed=0 AND s.chain_own_present=0 AND s.is_transaction=1 AND s.dispatch_paused=0 AND j.approved=1 AND j.fenced=0 AND (j.attention=1 OR EXISTS(SELECT 1 FROM musig2_status ms WHERE ms.txid=s.txid AND (ms.reason IN ('local_capacity','local_evidence_unavailable','public_evidence_unavailable') OR (ms.reason='local_marker_unavailable' AND s.quorum_complete=0)))){visibility}"),[],|r|r.get(0))?;
        Ok(ProposalCounts {
            total,
            active,
            needs_review,
            needs_resume,
            needs_attention: needs_review + needs_resume + musig2_attention,
            local_pending: self.pending_local_motions_at(my_slot)? as u64,
        })
    }

    /// Read bounded visible known proposals needing a current compact carrier.
    // The statement must outlive the rows iterator (edition 2021 tail temporaries).
    #[allow(clippy::let_and_return)]
    pub fn proposal_control_repair_candidates(
        &self,
        limit: usize,
    ) -> Result<Vec<Txid>, LedgerError> {
        self.ensure_usable()?;
        if limit == 0 || limit > 32 {
            return Err(LedgerError::Capacity);
        }
        let mut query=self.store.connection.prepare("SELECT s.txid FROM proposal_state s JOIN motions m ON m.txid=s.txid WHERE s.control_generation<(2*(SELECT COUNT(*) FROM proposal_declines d WHERE d.txid=s.txid)+(s.origin IS NOT NULL)) AND s.discarded=0 AND s.is_transaction=1 AND (s.origin IS NOT NULL OR EXISTS(SELECT 1 FROM proposal_declines d WHERE d.txid=s.txid)) AND (s.peer_adopted=1 OR s.own_cells=1 OR s.local_declined=1 OR m.signed_by_me_at IS NOT NULL OR EXISTS(SELECT 1 FROM retained_artifacts a WHERE a.txid=s.txid)) ORDER BY s.sequence LIMIT ?1")?;
        let result = query
            .query_map(params![limit as i64], |row| row.get::<_, Vec<u8>>(0))?
            .map(|row| decode_txid(&row.map_err(|_| LedgerError::Io)?).ok_or(LedgerError::Io))
            .collect();
        result
    }

    /// Retain one classified compact carrier for the expected lifecycle generation.
    pub fn retain_proposal_control_carrier(
        &mut self,
        txid: &Txid,
        expected_generation: u64,
        artifact: &RetainedArtifact,
    ) -> Result<bool, LedgerError> {
        self.check_durable()?;
        if artifact.txid != *txid {
            return Err(LedgerError::ContextMismatch);
        }
        let state = self
            .proposal_lifecycle(txid)?
            .ok_or(LedgerError::NoSuchMotion)?;
        if state.generation != expected_generation {
            return Err(LedgerError::StaleProposal);
        }
        if !state.permits_publication(true) {
            return Ok(false);
        }
        self.transaction(|tx| {
            let changed=tx.execute("UPDATE proposal_state SET control_generation=(2*(SELECT COUNT(*) FROM proposal_declines d WHERE d.txid=proposal_state.txid)+(origin IS NOT NULL)) WHERE txid=?1 AND generation=?2 AND control_generation<(2*(SELECT COUNT(*) FROM proposal_declines d WHERE d.txid=proposal_state.txid)+(origin IS NOT NULL))",params![key(txid).as_slice(),number(expected_generation)?])?;
            if changed==0 {return Ok(false);}
            self.retain_complete_control(tx,artifact,self.refresh_now)?;
            Ok(true)
        })
    }

    fn retain_complete_control(
        &self,
        tx: &Transaction<'_>,
        artifact: &RetainedArtifact,
        now: u64,
    ) -> Result<(), LedgerError> {
        self.retain_artifact(tx, artifact, now)?;
        tx.execute("INSERT OR IGNORE INTO proposal_control_artifacts(logical_id,txid,author,seal_json,local_decline_present,semantic_revision) SELECT ?1,?2,?3,?4,local_declined,(2*(SELECT COUNT(*) FROM proposal_declines d WHERE d.txid=s.txid)+(origin IS NOT NULL)) FROM proposal_state s WHERE txid=?2",params![artifact.logical_id.as_slice(),key(&artifact.txid).as_slice(),artifact.author.serialize().as_slice(),artifact.seal_json])?;
        Ok(())
    }

    /// Unknown or formation events have no proposal publication policy.
    pub fn proposal_publication_policy(
        &self,
        event_id: &[u8; 32],
    ) -> Result<Option<bool>, LedgerError> {
        self.ensure_usable()?;
        let row:Option<(Vec<u8>,bool,bool)>=self.store.connection.query_row("SELECT p.txid,p.is_control,p.retired FROM proposal_publications p WHERE p.event_id=?1 UNION ALL SELECT o.txid,EXISTS(SELECT 1 FROM maintenance_generations g JOIN proposal_control_artifacts c ON c.logical_id=g.logical_id WHERE g.event_id=o.event_id),0 FROM outbox o WHERE o.event_id=?1 AND o.txid IS NOT NULL AND NOT EXISTS(SELECT 1 FROM proposal_publications p WHERE p.event_id=o.event_id) LIMIT 1",[event_id.as_slice()],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?))).optional()?;
        let Some((id, control, retired)) = row else {
            return Ok(None);
        };
        let superseded:bool = self.store.connection.query_row("SELECT EXISTS(SELECT 1 FROM maintenance_generations g JOIN proposal_control_artifacts c ON c.logical_id=g.logical_id JOIN proposal_state s ON s.txid=c.txid WHERE g.event_id=?1 AND c.semantic_revision<s.control_generation)",[event_id.as_slice()],|row|row.get(0))?;
        let state = self.proposal_lifecycle(&decode_txid(&id).ok_or(LedgerError::Io)?)?;
        Ok(Some(state.is_some_and(|state| {
            !retired && !superseded && state.permits_publication(control)
        })))
    }

    /// Current chain observation pauses transport without retiring its durable
    /// obligation. A later reorg/observation can make the same bytes due again.
    pub(crate) fn proposal_publication_chain_paused(
        &self,
        event: &[u8; 32],
    ) -> Result<bool, LedgerError> {
        self.store.connection.query_row("SELECT EXISTS(SELECT 1 FROM outbox o JOIN proposal_state s ON s.txid=o.txid WHERE o.event_id=?1 AND (s.chain_own_present=1 OR s.chain_confirmed_conflict=1))",[event.as_slice()],|r|r.get(0)).map_err(|_|LedgerError::Io)
    }

    /// Remove delivery obligations, never the original signed evidence.
    pub fn retire_proposal_publications(
        &mut self,
        now: u64,
        limit: usize,
    ) -> Result<Vec<[u8; 32]>, LedgerError> {
        self.check_durable()?;
        if limit == 0 || limit > 64 {
            return Err(LedgerError::Capacity);
        }
        let mut query=self.store.connection.prepare("SELECT o.event_id FROM outbox o LEFT JOIN proposal_publications p ON p.event_id=o.event_id LEFT JOIN proposal_state s ON s.txid=COALESCE(p.txid,o.txid) WHERE COALESCE(p.txid,o.txid) IS NOT NULL AND (COALESCE(p.retired,0)=1 OR EXISTS(SELECT 1 FROM maintenance_generations g JOIN proposal_control_artifacts c ON c.logical_id=g.logical_id WHERE g.event_id=o.event_id AND c.semantic_revision<s.control_generation) OR s.txid IS NULL OR s.discarded=1 OR s.local_stopped=1 OR (s.closed_declines=1 AND COALESCE(p.is_control,EXISTS(SELECT 1 FROM maintenance_generations g JOIN proposal_control_artifacts c ON c.logical_id=g.logical_id WHERE g.event_id=o.event_id))=0)) ORDER BY o.event_id LIMIT ?1")?;
        let ids = query
            .query_map(params![limit as i64], |row| row.get::<_, Vec<u8>>(0))?
            .map(|row| {
                row.map_err(|_| LedgerError::Io)?
                    .try_into()
                    .map_err(|_| LedgerError::Io)
            })
            .collect::<Result<Vec<[u8; 32]>, _>>()?;
        drop(query);
        if ids.is_empty() {
            return Ok(ids);
        }
        self.transaction(|tx| {
            for id in &ids {
                tx.execute("INSERT INTO proposal_publications(event_id,txid,is_control,retired) SELECT o.event_id,o.txid,EXISTS(SELECT 1 FROM maintenance_generations g JOIN proposal_control_artifacts c ON c.logical_id=g.logical_id WHERE g.event_id=o.event_id),1 FROM outbox o WHERE o.event_id=?1 ON CONFLICT(event_id) DO UPDATE SET retired=1",[id.as_slice()])?;
                let changed=tx.execute("UPDATE maintenance_generations SET outcome='expired',completed_at=?2 WHERE event_id=?1 AND outcome='pending'",params![id.as_slice(),number(now)?])?;
                if changed>0 {tx.execute("UPDATE maintenance_meta SET expired=expired+1 WHERE singleton=1",[])?;}
                tx.execute("DELETE FROM outbox WHERE event_id=?1",[id.as_slice()])?;
            } Ok(())
        })?;
        Ok(ids)
    }

    #[cfg(test)]
    /// Whether a durable local decline still lacks an original delivery receipt.
    pub fn decline_delivery_pending(&self, txid: &Txid) -> Result<bool, LedgerError> {
        self.decline_delivery_pending_at(txid)
    }

    /// Report actual undelivered local proof work, rather than mere queue admission.
    pub fn decline_delivery_pending_at(&self, txid: &Txid) -> Result<bool, LedgerError> {
        self.store.connection.query_row("SELECT EXISTS(SELECT 1 FROM proposal_declines d JOIN proposal_state s ON s.txid=d.txid WHERE d.txid=?1 AND d.local=1 AND d.observed_on_relay=0 AND s.is_transaction=1 AND (NOT EXISTS(SELECT 1 FROM proposal_decline_delivery p WHERE p.txid=d.txid AND p.slot=d.slot) OR EXISTS(SELECT 1 FROM proposal_decline_delivery p JOIN outbox o ON o.event_id=p.event_id WHERE p.txid=d.txid AND p.slot=d.slot)))",params![key(txid).as_slice()],|row|row.get(0)).map_err(|_|LedgerError::Io)
    }

    /// Report a saved own contribution with outstanding relay deliveries,
    /// rather than claiming that no relay or member has received it. The companion of `decline_delivery_pending_at`
    /// for the other thing this device publishes about a motion. The row leaves
    /// the outbox only when every relay has taken it, so its presence is the
    /// undelivered fact; a maintenance republication is refresh work and not a
    /// first delivery, and a control carrier belongs to the decline projection.
    /// A motion discarded, closed by declines, or whose publication was retired owes
    /// nothing and reports false.
    pub fn contribution_delivery_pending_at(&self, txid: &Txid) -> Result<bool, LedgerError> {
        self.store.connection.query_row("SELECT EXISTS(SELECT 1 FROM outbox o JOIN proposal_state s ON s.txid=o.txid LEFT JOIN proposal_publications p ON p.event_id=o.event_id WHERE o.txid=?1 AND s.own_cells=1 AND s.discarded=0 AND s.closed_declines=0 AND s.local_stopped=0 AND s.is_transaction=1 AND COALESCE(p.retired,0)=0 AND COALESCE(p.is_control,0)=0 AND NOT EXISTS(SELECT 1 FROM maintenance_generations g WHERE g.event_id=o.event_id))",params![key(txid).as_slice()],|row|row.get(0)).map_err(|_|LedgerError::Io)
    }

    #[cfg(test)]
    /// Count authored incomplete proposals still occupying admission capacity.
    pub fn pending_local_motions(&self, my_slot: u8) -> Result<usize, LedgerError> {
        self.pending_local_motions_at(my_slot)
    }

    /// Count authored quota at the explicit caller time before a preparation admission.
    pub fn pending_local_motions_at(&self, _my_slot: u8) -> Result<usize, LedgerError> {
        self.store.connection.query_row("SELECT COUNT(*) FROM motions m JOIN proposal_state s ON s.txid=m.txid WHERE m.first_seen_from='mine' AND NOT EXISTS(SELECT 1 FROM temp.journal_settled j WHERE j.txid=s.txid) AND s.quorum_complete=0 AND s.closed_declines=0 AND s.local_stopped=0 AND s.chain_confirmed_conflict=0 AND s.chain_own_present=0 AND s.discarded=0 AND s.is_transaction=1",[],|row|row.get(0)).map_err(|_|LedgerError::Io)
    }

    #[cfg(test)]
    /// Update current presentation suppression without changing quota classification.
    pub fn set_proposal_chain_suppressed(
        &mut self,
        txid: &Txid,
        suppressed: bool,
    ) -> Result<(), LedgerError> {
        self.check_durable()?;
        let changed = self.store.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM proposal_state WHERE txid=?1 AND chain_suppressed<>?2)",
            params![key(txid).as_slice(), suppressed],
            |row| row.get::<_, bool>(0),
        )?;
        if !changed {
            return Ok(());
        }
        self.transaction(|tx|{tx.execute("UPDATE proposal_state SET chain_suppressed=?2,revision=revision+1 WHERE txid=?1 AND chain_suppressed<>?2",params![key(txid).as_slice(),suppressed])?;Ok(())})
    }

    /// Persist current conflict and own-execution facts separately from sticky history.
    pub fn set_proposal_chain_state(
        &mut self,
        txid: &Txid,
        suppressed: bool,
        confirmed_conflict: bool,
        own_present: bool,
    ) -> Result<(), LedgerError> {
        self.check_durable()?;
        // The original writer owns this check and update without a yield.
        // An unchanged observation has no mutation to commit: an empty
        // transaction would advance the durability barrier and invalidate
        // retained signing reads while they acquire fresh chain evidence.
        // Actual changes still cross the same transaction/revision boundary.
        let changed = self.store.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM proposal_state WHERE txid=?1 AND (chain_suppressed<>?2 OR chain_confirmed_conflict<>?3 OR chain_own_present<>?4))",
            params![key(txid).as_slice(), suppressed, confirmed_conflict, own_present],
            |row| row.get::<_, bool>(0),
        )?;
        if !changed {
            return Ok(());
        }
        self.transaction(|tx|{tx.execute("UPDATE proposal_state SET activity_revision=activity_revision+(chain_confirmed_conflict<>?3 OR chain_own_present<>?4),chain_suppressed=?2,chain_confirmed_conflict=?3,chain_own_present=?4,revision=revision+1 WHERE txid=?1 AND (chain_suppressed<>?2 OR chain_confirmed_conflict<>?3 OR chain_own_present<>?4)",params![key(txid).as_slice(),suppressed,confirmed_conflict,own_present])?;Ok(())})
    }

    /// Exact disposal proof is rechecked under the same store lease as signing.
    pub fn discard_private_preparation(
        &mut self,
        txid: &Txid,
        expected_incarnation: u64,
    ) -> Result<(), LedgerError> {
        self.check_durable()?;
        let state = self
            .proposal_lifecycle(txid)?
            .ok_or(LedgerError::NoSuchMotion)?;
        if state.incarnation != expected_incarnation {
            return Err(LedgerError::StaleProposal);
        }
        if state.discarded {
            return Ok(());
        }
        if !self.is_private_preparation(txid)? {
            return Err(LedgerError::ProposalIneligible);
        }
        self.commit_lifecycle_records(&[LifecycleJournal::Discard {
            txid: key(txid),
            incarnation: expected_incarnation,
        }])?;
        #[cfg(any(test, feature = "test-support"))]
        crate::table::cut::Cut::FixedDiscardProjection.reached();
        // The protected discard already removed ownership. Cold open repeats
        // this cleanup if a process dies before these unused files are removed.
        if self.cleanup_unprepared_signing().is_err() {
            self.require_reopen();
            return Err(LedgerError::ReopenRequired);
        }
        Ok(())
    }

    /// D9: this device stops working on `txid`. Local only: it frees the
    /// payment's place and stops its delivery and republication; consent,
    /// consumed nonces and bindings stay, and nothing is sent. Callers check
    /// eligibility (`Member::payment_work_stoppable`).
    pub fn stop_payment_work(&mut self, txid: &Txid) -> Result<(), LedgerError> {
        self.check_durable()?;
        if self.is_settled(txid)? {
            return Err(LedgerError::ProposalClosed);
        }
        let state = self
            .proposal_lifecycle(txid)?
            .ok_or(LedgerError::NoSuchMotion)?;
        if state.local_stopped {
            return Ok(());
        }
        self.commit_lifecycle_records(&[LifecycleJournal::LocalStop { txid: key(txid) }])
    }

    /// Cheap presentation hint; execution still performs the full private-disposal proof.
    pub fn private_preparation_hint(&self, txid: &Txid) -> Result<bool, LedgerError> {
        self.ensure_usable()?;
        self.store.connection.query_row("SELECT EXISTS(SELECT 1 FROM motions m JOIN proposal_state s ON s.txid=m.txid WHERE m.txid=?1 AND m.first_seen_from='mine' AND m.signed_by_me_at IS NULL AND m.broadcast_attempted_at IS NULL AND s.discarded=0 AND s.peer_adopted=0 AND s.own_cells=0 AND s.quorum_complete=0 AND s.broadcast_attempted=0 AND s.local_declined=0 AND s.closed_declines=0 AND s.local_stopped=0 AND NOT EXISTS(SELECT 1 FROM temp.journal_authorizations a WHERE a.txid=m.txid) AND NOT EXISTS(SELECT 1 FROM outbox o WHERE o.txid=m.txid) AND NOT EXISTS(SELECT 1 FROM retained_artifacts a WHERE a.txid=m.txid) AND NOT EXISTS(SELECT 1 FROM proposal_control_artifacts c WHERE c.txid=m.txid))",[key(txid).as_slice()],|row|row.get(0)).map_err(|_|LedgerError::Io)
    }

    /// Prove disposal eligibility without changing the proposal or invoking signing.
    pub fn is_private_preparation(&self, txid: &Txid) -> Result<bool, LedgerError> {
        let Some(state) = self.proposal_lifecycle(txid)? else {
            return Ok(false);
        };
        if state.discarded {
            return Ok(false);
        }
        let motion = self.motion(txid)?.ok_or(LedgerError::NoSuchMotion)?;
        let psbt = bitcoin::Psbt::deserialize(&motion.psbt)
            .map_err(|_| LedgerError::ProposalIneligible)?;
        let peer: bool = self
            .store
            .connection
            .query_row(
                "SELECT peer_adopted<>0 FROM proposal_state WHERE txid=?1",
                [key(txid).as_slice()],
                |row| row.get(0),
            )?;
        let owed:bool=self.store.connection.query_row("SELECT EXISTS(SELECT 1 FROM outbox WHERE txid=?1) OR EXISTS(SELECT 1 FROM retained_artifacts WHERE txid=?1) OR EXISTS(SELECT 1 FROM proposal_control_artifacts WHERE txid=?1)",[key(txid).as_slice()],|row|row.get(0))?;
        Ok(!(motion.first_seen_from != FirstSeenFrom::Mine
            || peer
            || owed
            || self.has_signing_intent(txid)
            || motion.signed_by_me_at.is_some()
            || motion.broadcast_attempted_at.is_some()
            || state.own_cells
            || state.quorum_complete
            || state.broadcast_attempted
            || state.local_declined
            || state.closed()
            || psbt.inputs.iter().any(|input| {
                !input.partial_sigs.is_empty()
                    || input.final_script_witness.is_some()
                    || input.final_script_sig.is_some()
            })))
    }

    /// Atomically fence a final local refusal and its original delivery obligation.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_local_decline(
        &mut self,
        txid: &Txid,
        decline: &DeclineProof,
        operation_id: [u8; 32],
        expected_generation: u64,
        now: u64,
        outbox: Option<OutboxRow<'_>>,
        artifact: Option<&RetainedArtifact>,
    ) -> Result<ProposalLifecycle, LedgerError> {
        if decline.slot >= 20 || decline.proof.is_empty() || decline.proof.len() > 512 {
            return Err(LedgerError::ContextMismatch);
        }
        self.check_durable()?;
        let had_fixed_reservation = self.fixed_payment(txid)?.is_some();
        let operation: Option<Vec<u8>> = self
            .store
            .connection
            .query_row(
                "SELECT txid FROM proposal_declines WHERE operation_id=?1",
                [operation_id.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        if operation.is_some_and(|id| id.as_slice() != key(txid).as_slice()) {
            return Err(LedgerError::StaleProposal);
        }
        let existing: Option<Vec<u8>> = self
            .store
            .connection
            .query_row(
                "SELECT proof FROM proposal_declines WHERE txid=?1 AND slot=?2 AND local=1",
                params![key(txid).as_slice(), decline.slot],
                |row| row.get(0),
            )
            .optional()?;
        let state = self
            .proposal_lifecycle(txid)?
            .ok_or(LedgerError::NoSuchMotion)?;
        let mut records = Vec::new();
        if let Some(proof) = existing {
            if proof != decline.proof {
                return Err(LedgerError::ContextMismatch);
            }
        } else {
            if state.generation != expected_generation {
                return Err(LedgerError::StaleProposal);
            }
            if !state.permits_signing() {
                return Err(LedgerError::ProposalClosed);
            }
            let motion = self.motion(txid)?.ok_or(LedgerError::NoSuchMotion)?;
            // Host consumption precedes its journal receipt. A missing receipt
            // after a crash is not evidence that approved signing stayed unused.
            // Match the public eligibility query: consent fences local Decline.
            if self.fixed_has_consumption(txid)?
                || self.has_signing_intent(txid)
                || state.own_cells
                || state.quorum_complete
                || state.broadcast_attempted
                || state.observed_broadcast
                || motion.signed_by_me_at.is_some()
                || motion.broadcast_attempted_at.is_some()
            {
                return Err(LedgerError::ProposalIneligible);
            }
            records.push(LifecycleJournal::Decline {
                txid: key(txid),
                decline: decline.clone(),
                local: true,
                operation_id: Some(operation_id),
            });
            let (members, threshold) = self.decline_roster_counts()?;
            if members > 20 || threshold == 0 || threshold > members || decline.slot >= members {
                return Err(LedgerError::ContextMismatch);
            }
            let count = state
                .declines
                .iter()
                .filter(|proof| proof.slot != decline.slot)
                .count()
                + 1;
            if count >= usize::from(members - threshold + 1) {
                records.push(LifecycleJournal::Closure {
                    txid: key(txid),
                    cause: ClosureCause::Declines,
                });
            }
        }
        if artifact.is_some_and(|artifact| artifact.txid != *txid) {
            return Err(LedgerError::ContextMismatch);
        }
        let delivery_plan = outbox
            .map(|row| {
                self.preflight_delivery_sql(
                    txid,
                    *row.event_id,
                    (row.event_json.len() + 2 * artifact.map_or(0, |a| a.seal_json.len()) + 8192)
                        as u64,
                    None,
                )
            })
            .transpose()?;
        let records = self.append_lifecycle_records(&records)?;
        let sequence = self.log_length()?;
        let result=self.transaction(|tx| {
            for record in &records {apply_record(tx,record)?;}
            let delivered:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM proposal_decline_delivery WHERE txid=?1 AND slot=?2)",params![key(txid).as_slice(),decline.slot],|row|row.get(0))?;
            if !delivered {
                if let Some(row)=outbox {
            if let Some(artifact)=artifact {
                self.retain_complete_control(tx,artifact,now)?;
                tx.execute("INSERT OR IGNORE INTO musig2_delivery(event,logical) VALUES(?1,?2)",
                    params![row.event_id.as_slice(),artifact.logical_id.as_slice()])?;
                tx.execute("UPDATE proposal_state SET control_generation=(2*(SELECT COUNT(*) FROM proposal_declines d WHERE d.txid=proposal_state.txid)+(origin IS NOT NULL)) WHERE txid=?1",[key(txid).as_slice()])?;
            }
                    Self::queue_original(tx,txid,row,true)?;
                    if let Some(plan)=&delivery_plan {super::local_delivery_consumption::apply_delivery_consumption(tx,plan)?;}
                    tx.execute("INSERT INTO proposal_decline_delivery(txid,slot,event_id) VALUES(?1,?2,?3)",params![key(txid).as_slice(),decline.slot,row.event_id.as_slice()])?;
                }
            }
            self.mark_software_sql_applied(tx,txid)?;
            self.record_log_length(tx,sequence)
        });
        if result.is_err() && !records.is_empty() {
            self.require_reopen();
            return Err(LedgerError::ReopenRequired);
        }
        result?;
        if had_fixed_reservation
            && self.fixed_payment(txid)?.is_none()
            && self.cleanup_unprepared_signing().is_err()
        {
            self.require_reopen();
            return Err(LedgerError::ReopenRequired);
        }
        self.proposal_lifecycle(txid)?
            .ok_or(LedgerError::NoSuchMotion)
    }

    /// Use the authenticated wallet quorum to decide whether declines close the proposal.
    fn decline_roster_counts(&self) -> Result<(u8, u8), LedgerError> {
        let context = self
            .operating_context()?
            .ok_or(LedgerError::ContextMismatch)?;
        let members = u8::try_from(context.members).map_err(|_| LedgerError::ContextMismatch)?;
        let threshold =
            u8::try_from(context.threshold).map_err(|_| LedgerError::ContextMismatch)?;
        if members < 2 || threshold == 0 || threshold > members {
            return Err(LedgerError::ContextMismatch);
        }
        Ok((members, threshold))
    }

    fn queue_original(
        tx: &Transaction<'_>,
        txid: &Txid,
        row: OutboxRow<'_>,
        control: bool,
    ) -> Result<(), LedgerError> {
        tx.execute("INSERT OR IGNORE INTO outbox(event_id,event_json,created_at,size_class,relay_list_hash,relay_ok_mask,txid) VALUES(?1,?2,?3,?4,?5,0,?6)",params![row.event_id.as_slice(),row.event_json,number(row.created_at)?,row.size_class,row.relay_list_hash.as_slice(),key(txid).as_slice()])?;
        tx.execute("INSERT OR IGNORE INTO proposal_publications(event_id,txid,is_control) VALUES(?1,?2,?3)",params![row.event_id.as_slice(),key(txid).as_slice(),control])?;
        Ok(())
    }
}

struct IndexChanges {
    metadata: bool,
    inputs: Option<Vec<Vec<u8>>>,
    quorum: bool,
}
impl IndexChanges {
    fn any(&self) -> bool {
        self.metadata || self.inputs.is_some() || self.quorum
    }
}

// Compare the effective update, not incoming defaults. None preserves prior
// verified display metadata; own/quorum evidence remains monotonic. A checked
// unsupported presentation stays checked until the PSBT-change trigger dirties it.
fn index_changes(
    connection: &rusqlite::Connection,
    index: &MotionIndexUpdate,
) -> Result<IndexChanges, LedgerError> {
    if index.inputs.len() > 112
        || index.summary.as_ref().is_some_and(|s| s.len() > 4096)
        || index.recipient.as_ref().is_some_and(|s| s.len() > 512)
    {
        return Err(LedgerError::Capacity);
    }
    let amount = index.amount_sat.map(number).transpose()?;
    let (metadata, quorum): (bool,bool) = connection.query_row("SELECT NOT(amount_sat IS COALESCE(?2,amount_sat) AND recipient IS COALESCE(?3,recipient) AND signatures IS ?4 AND threshold IS ?5 AND own_cells IS MAX(own_cells,?6) AND own_complete IS MAX(own_complete,?7) AND quorum_complete IS MAX(quorum_complete,?8) AND details_available IS CASE WHEN ?10 IS NULL AND summary IS NOT NULL THEN details_available ELSE ?9 END AND summary IS COALESCE(?10,summary) AND dirty IS CASE WHEN COALESCE(?10,summary) IS NULL THEN dirty ELSE 0 END AND locally_live IS MAX(locally_live,?6)),(?8 AND m.signing_complete=0) FROM proposal_state s JOIN motions m ON m.txid=s.txid WHERE s.txid=?1",params![key(&index.txid).as_slice(),amount,index.recipient,index.signatures,index.threshold,index.own_cells,index.own_complete,index.quorum_complete,index.details_available,index.summary],|row|Ok((row.get(0)?,row.get(1)?))).optional()?.ok_or(LedgerError::NoSuchMotion)?;
    let incoming = index
        .inputs
        .iter()
        .map(encode_outpoint)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let mut query = connection
        .prepare("SELECT outpoint FROM proposal_inputs WHERE txid=?1 ORDER BY outpoint LIMIT 113")?;
    let stored = query
        .query_map([key(&index.txid).as_slice()], |row| {
            row.get::<_, Vec<u8>>(0)
        })?
        .collect::<Result<Vec<_>, _>>()?;
    if stored.len() > 112 {
        return Err(LedgerError::Capacity);
    }
    Ok(IndexChanges {
        metadata,
        inputs: (stored != incoming).then_some(incoming),
        quorum,
    })
}

pub(super) fn apply_index(
    tx: &Transaction<'_>,
    index: &MotionIndexUpdate,
) -> Result<(), LedgerError> {
    let changes = index_changes(tx, index)?;
    if !changes.any() {
        return Ok(());
    }
    if let Some(inputs) = &changes.inputs {
        tx.execute(
            "DELETE FROM proposal_inputs WHERE txid=?1",
            [key(&index.txid).as_slice()],
        )?;
        for input in inputs {
            tx.execute(
                "INSERT INTO proposal_inputs(txid,outpoint) VALUES(?1,?2)",
                params![key(&index.txid).as_slice(), input],
            )?;
        }
    }
    if changes.metadata || changes.inputs.is_some() {
        tx.execute("UPDATE proposal_state SET activity_revision=activity_revision+(signatures<>?4 OR own_cells<?6 OR own_complete<?7 OR quorum_complete<?8),amount_sat=COALESCE(?2,amount_sat),recipient=COALESCE(?3,recipient),signatures=?4,threshold=?5,own_cells=MAX(own_cells,?6),own_complete=MAX(own_complete,?7),quorum_complete=MAX(quorum_complete,?8),details_available=CASE WHEN ?10 IS NULL AND summary IS NOT NULL THEN details_available ELSE ?9 END,summary=COALESCE(?10,summary),dirty=CASE WHEN COALESCE(?10,summary) IS NULL THEN dirty ELSE 0 END,revision=revision+1,locally_live=MAX(locally_live,?6) WHERE txid=?1",params![key(&index.txid).as_slice(),index.amount_sat.map(number).transpose()?,index.recipient,index.signatures,index.threshold,index.own_cells,index.own_complete,index.quorum_complete,index.details_available,index.summary])?;
    }
    if changes.quorum {
        tx.execute(
            "UPDATE motions SET signing_complete=1 WHERE txid=?1 AND signing_complete=0",
            [key(&index.txid).as_slice()],
        )?;
    }
    Ok(())
}

fn validate_terms(terms: &OriginTerms) -> Result<(), LedgerError> {
    if terms.proof.len() != crate::table::proposal_lifecycle::CURRENT_ORIGIN_STAMP_BYTES
        || terms.proof.first() != Some(&2)
        || terms.terms_id != terms.header_digest
    {
        return Err(LedgerError::ContextMismatch);
    }
    Ok(())
}

// Unknown controls retain only bounded proof bytes and their first receipt time.
// Their relay seals are deliberately absent: passive staging is not repair work.
fn stage_controls(tx: &Transaction<'_>, update: &ProposalControlUpdate) -> Result<(), LedgerError> {
    tx.execute(
        "DELETE FROM proposal_orphans WHERE first_received<=?1",
        [number(update.now.saturating_sub(60 * 24 * 60 * 60))?],
    )?;
    if let Some(origin) = &update.origin {
        validate_terms(origin)?;
        tx.execute("INSERT OR IGNORE INTO proposal_orphans(txid,slot,kind,proof,terms_id,header_digest,first_received) VALUES(?1,?2,0,?3,?4,?5,?6)",params![key(&update.txid).as_slice(),update.origin_slot,origin.proof,origin.terms_id.as_slice(),origin.header_digest.as_slice(),number(update.now)?])?;
    }
    for decline in &update.declines {
        if decline.slot >= 20 || decline.proof.is_empty() || decline.proof.len() > 512 {
            return Err(LedgerError::ContextMismatch);
        }
        tx.execute("INSERT OR IGNORE INTO proposal_orphans(txid,slot,kind,proof,first_received) VALUES(?1,?2,1,?3,?4)",params![key(&update.txid).as_slice(),decline.slot,decline.proof,number(update.now)?])?;
    }
    let (count,bytes,max_signer):(usize,usize,usize)=tx.query_row("SELECT COUNT(*),COALESCE(SUM(length(proof)+128),0),(SELECT COALESCE(MAX(n),0) FROM (SELECT COUNT(*) n FROM proposal_orphans GROUP BY slot)) FROM proposal_orphans",[],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?)))?;
    if count > MAX_ORPHAN_RECORDS || bytes > MAX_ORPHAN_BYTES || max_signer > MAX_ORPHANS_PER_SIGNER
    {
        return Err(LedgerError::Capacity);
    }
    Ok(())
}
