//! Protected complete Bitcoin evidence; no private signing or approval here.
use super::*;
use crate::envelope::payload::Payload;
use crate::motion::signing_context::VerifiedCompletion;
use crate::store::{
    fixed_acts,
    fixed_payments::{self, Payment, Record, BUDGET},
    proposal_journal::Record as Journal,
    resource_budget::Charge,
    signing_blobs::Kind,
};

fn invalid() -> LedgerError {
    LedgerError::ContextMismatch
}

// The protected completion is the authority for transaction and signatures.
// SQL may additionally cache bounded output derivation hints. They remain
// hints: every wallet review calls hold(), rederives the output script under
// the formed policy, and discards anything that does not prove ownership.
// Replaying the witness must not erase a later, independently checked hint.
fn preserve_output_hints(protected: &mut bitcoin::Psbt, cached: &bitcoin::Psbt) {
    if protected.unsigned_tx != cached.unsigned_tx {
        return;
    }
    for (output, hint) in protected.outputs.iter_mut().zip(&cached.outputs) {
        if !output.tap_key_origins.is_empty() || hint.tap_key_origins.len() != 1 {
            continue;
        }
        let (key, (leaves, (fingerprint, path))) = hint.tap_key_origins.iter().next().unwrap();
        let steps: &[bitcoin::bip32::ChildNumber] = path.as_ref();
        if hint.tap_internal_key != Some(*key)
            || !leaves.is_empty()
            || *fingerprint != bitcoin::bip32::Fingerprint::default()
            || !matches!(
                steps,
                [
                    bitcoin::bip32::ChildNumber::Normal { index: 0 | 1 },
                    bitcoin::bip32::ChildNumber::Normal { .. }
                ]
            )
        {
            continue;
        }
        output.tap_internal_key = Some(*key);
        output.tap_key_origins.clone_from(&hint.tap_key_origins);
    }
}

impl Ledger {
    /// Real consent and its host fence are one frame. This uses the fixed
    /// payment's existing output promises, not a second software-signing slot.
    pub(crate) fn fixed_authorize_payment(
        &mut self,
        authorization: &crate::store::proposals::ExactAuthorization,
        host_binding: [u8; 32],
    ) -> Result<(), LedgerError> {
        if let Some(record) = self.fixed_payment_authorization(authorization, host_binding)? {
            self.append_journal_payload(&record.encode().ok_or(LedgerError::Capacity)?)?;
            crate::table::cut::Cut::AfterSigningLatched.reached();
        }
        Ok(())
    }

    /// Exact consent record prepared on the original owner. This is not a live
    /// signing permit; its original review/revision must still gate dispatch.
    pub(in crate::store) fn fixed_payment_authorization(
        &self,
        authorization: &crate::store::proposals::ExactAuthorization,
        host_binding: [u8; 32],
    ) -> Result<Option<Journal>, LedgerError> {
        let auth = self.checked_local_authorization(authorization)?;
        if auth.recovered
            || auth.state != LatchState::Signing
            || host_binding == [0; 32]
            || self.fixed_capacity(&auth.txid)?.is_none()
        {
            return Err(invalid());
        }
        let payment = self.fixed_payment(&auth.txid)?.ok_or_else(invalid)?;
        if let Some(old) = self.exact_authorization(&auth.txid)? {
            let mut expected = auth.clone();
            expected.state = old.state;
            if !old.recovered {
                return if old == expected
                    && old.state != LatchState::Released
                    && payment.proposer_host == Some(host_binding)
                {
                    Ok(None)
                } else {
                    Err(invalid())
                };
            }
            if !crate::store::proposal_journal::authorization_follows(&old, &auth) {
                return Err(invalid());
            }
        }
        let record = Journal::FixedPaymentAuthorization {
            authorization: auth.clone(),
            host_binding,
        };
        self.reserve_journal_records(&[
            record.clone(),
            Journal::Authorization(crate::store::proposals::ExactAuthorization {
                state: LatchState::Signed,
                ..auth.clone()
            }),
        ])?;
        Ok(Some(record))
    }
    pub(super) fn fixed_closed_completion_projected(
        &self,
        txid: &Txid,
    ) -> Result<bool, LedgerError> {
        if !self.fixed_work_closed(txid)? {
            return Ok(false);
        }
        let Some(motion) = self.motion(txid)? else {
            return Ok(false);
        };
        if !motion.signing_complete {
            return Ok(false);
        }
        let Payload::PsbtWithTerms { psbt, .. } = self.fixed_completion_payload(txid)? else {
            return Err(invalid());
        };
        let protected = bitcoin::Psbt::deserialize(&psbt).map_err(|_| invalid())?;
        let cached = bitcoin::Psbt::deserialize(&motion.psbt).map_err(|_| invalid())?;
        Ok(protected.unsigned_tx == cached.unsigned_tx
            && protected
                .inputs
                .iter()
                .zip(&cached.inputs)
                .all(|(a, b)| a.tap_key_sig == b.tap_key_sig))
    }
    pub(crate) fn fixed_settle_closed_completion(
        &mut self,
        txid: &Txid,
    ) -> Result<(), LedgerError> {
        self.fixed_project_completion(txid)?;
        self.fixed_finish_closed_work(txid)?;
        if !self.fixed_closed_completion_projected(txid)? {
            return Err(invalid());
        }
        let p = self.fixed_payment(txid)?.ok_or_else(invalid)?;
        self.settle_local_sql_scope(p.owner)?;
        if p.remaining > crate::store::fixed_capacity::FRAME {
            self.fixed_payment_record(Record::ClosedPublicSettled {
                txid: txid.to_byte_array(),
            })?;
        }
        self.fixed_public_recovery.remove(txid);
        Ok(())
    }
    pub(crate) fn fixed_reserve_public_delivery(&mut self, txid: &Txid) -> Result<(), LedgerError> {
        let p = self.fixed_payment(txid)?.ok_or_else(invalid)?;
        if p.completion.is_none() {
            return Err(invalid());
        }
        self.reserve_local_execution_sql(txid, p.owner, super::admission::LOCAL_ACTION_SQL_RESERVE)
    }

    /// Retained rows are measured as actual storage. Only this owner's final
    /// original and initial outgoing wrap are attributed to its SQL promise.
    pub(super) fn fixed_completion_retained_charge(&self, txid: &Txid) -> Result<u64, LedgerError> {
        let p = self.fixed_payment(txid)?.ok_or_else(invalid)?;
        let bytes:u64=self.store.connection.query_row(
            "SELECT COALESCE((SELECT SUM(length(r.seal_json)) FROM retained_artifacts r WHERE r.txid=?1 AND r.logical_id IN
                (SELECT d.logical FROM musig2_delivery d JOIN local_delivery_consumption c ON c.event_id=d.event WHERE c.scope=?2)),0)
              +COALESCE((SELECT SUM(length(o.event_json)) FROM outbox o JOIN local_delivery_consumption c ON c.event_id=o.event_id WHERE c.scope=?2 AND c.txid=?1),0)",
            rusqlite::params![txid.to_byte_array().as_slice(),p.owner.as_slice()],|r|r.get(0))?;
        bytes.checked_add(32 * 1024).ok_or(LedgerError::Capacity)
    }

    fn fixed_settle_public_work(&mut self, txid: &Txid) -> Result<(), LedgerError> {
        let p = self.fixed_payment(txid)?.ok_or_else(invalid)?;
        if !p.private_work_retired || !self.fixed_completion_delivery_projected(txid)? {
            return Err(invalid());
        }
        self.settle_local_sql_scope(p.owner)?;
        #[cfg(any(test, feature = "test-support"))]
        crate::table::cut::Cut::FixedPublicSqlSettled.reached();
        if p.remaining > crate::store::fixed_capacity::FRAME {
            self.fixed_payment_record(Record::PublicWorkSettled {
                txid: txid.to_byte_array(),
            })?;
        }
        #[cfg(any(test, feature = "test-support"))]
        crate::table::cut::Cut::FixedPublicWorkSettled.reached();
        Ok(())
    }
    pub(crate) fn fixed_payment(&self, txid: &Txid) -> Result<Option<Payment>, LedgerError> {
        self.with_journal_index(|i| {
            Ok(i.fixed_acts
                .payments
                .payments
                .get(&txid.to_byte_array())
                .cloned())
        })
    }

    pub(crate) fn fixed_prepare_payment(
        &mut self,
        txid: Txid,
        wallet: [u8; 32],
        configuration: [u8; 32],
        baseline: [u8; 32],
        seat: u8,
    ) -> Result<Payment, LedgerError> {
        if let Some(record) =
            self.fixed_payment_reservation(txid, wallet, configuration, baseline, seat)?
        {
            let owner = fixed_payments::owner(wallet, configuration, txid.to_byte_array());
            self.reserve_local_execution_sql(
                &txid,
                owner,
                super::admission::LOCAL_ACTION_SQL_RESERVE,
            )?;
            self.signing_blobs(true)?.reserve_owned(
                owner,
                &[Kind::FixedCompletion, Kind::FixedCompletionPublication],
            )?;
            self.fixed_payment_record(record)?;
        }
        self.fixed_payment(&txid)?.ok_or_else(invalid)
    }

    /// Prepare the exact public payment record and its resource preflight.
    /// The scoped SQL promise and physical slots must precede its append.
    pub(in crate::store) fn fixed_payment_reservation(
        &self,
        txid: Txid,
        wallet: [u8; 32],
        configuration: [u8; 32],
        baseline: [u8; 32],
        seat: u8,
    ) -> Result<Option<Record>, LedgerError> {
        self.check_durable()?;
        if let Some(p) = self.fixed_payment(&txid)? {
            if p.wallet != wallet
                || p.configuration != configuration
                || p.baseline != baseline
                || p.seat != seat
            {
                return Err(invalid());
            }
            return Ok(None);
        }
        if self.current_configuration_id()? != Some(configuration) || !self.holds_motion(&txid)? {
            return Err(invalid());
        }
        let header = self.motion(&txid)?.ok_or_else(invalid)?.header;
        let record = Record::Reserved {
            txid: txid.to_byte_array(),
            wallet,
            configuration,
            baseline,
            seat,
            display: fixed_payments::Display {
                proposer: header.proposer_slot,
                memo: header.memo,
                replaces: header.replaces.map(|id| id.to_byte_array()),
            },
        };
        let journal = Journal::FixedAct(fixed_acts::Record::Payment(record.clone()));
        self.reserve_journal_records(&[journal])?;
        let kinds = [Kind::FixedCompletion, Kind::FixedCompletionPublication];
        self.require_disk_space(
            Charge {
                journal_bytes: BUDGET as u64,
                sql_bytes: 0,
                blob_bytes: kinds.iter().map(|k| k.limit() as u64 + 4096).sum(),
                blob_files: kinds.len() as u64,
            },
            0,
        )?;
        Ok(Some(record))
    }

    pub(crate) fn fixed_save_completion(
        &mut self,
        verified: &VerifiedCompletion,
        seat: u8,
    ) -> Result<Payment, LedgerError> {
        let txid = verified.psbt().unsigned_tx.compute_txid();
        if self.is_settled(&txid)? {
            return Err(LedgerError::ProposalClosed);
        }
        self.fixed_finish_closed_work(&txid)?;
        let old = self.fixed_payment(&txid)?;
        if let Some(p) = &old {
            if p.wallet != verified.wallet()
                || p.configuration != verified.configuration()
                || p.baseline != verified.baseline()
                || p.seat != seat
            {
                return Err(invalid());
            }
            if p.completion
                .as_ref()
                .is_some_and(|r| self.fixed_read(r).is_ok())
            {
                return Ok(p.clone());
            }
        }
        let display = match &old {
            Some(p) => p.display.clone(),
            None => {
                let h = self.motion(&txid)?.ok_or_else(invalid)?.header;
                fixed_payments::Display {
                    proposer: h.proposer_slot,
                    memo: h.memo,
                    replaces: h.replaces.map(|id| id.to_byte_array()),
                }
            }
        };
        let origin = self.with_journal_index(|i| {
            i.lifecycle
                .proposal(&txid.to_byte_array())
                .and_then(|p| p.origin.clone())
                .ok_or_else(invalid)
        })?;
        let payload = Payload::PsbtWithTerms {
            wallet_id: verified.wallet(),
            unsigned_txid: txid,
            proposer_slot: display.proposer,
            memo: display.memo,
            replaces: display.replaces.map(Txid::from_byte_array),
            psbt: verified.psbt().serialize(),
            origin_stamp: origin.proof,
        };
        let body = payload.encode().map_err(|_| LedgerError::Capacity)?;
        let p = self.fixed_prepare_payment(
            txid,
            verified.wallet(),
            verified.configuration(),
            verified.baseline(),
            seat,
        )?;
        if p.completion.is_some() || self.fixed_work_closed(&txid)? {
            self.fixed_repair_capacity(&txid)?;
        }
        let blobs = self.signing_blobs(false)?;
        if p.completion.is_none() && self.fixed_work_closed(&txid)? {
            self.reserve_local_execution_sql(
                &txid,
                p.owner,
                super::admission::LOCAL_ACTION_SQL_RESERVE,
            )?;
            blobs.ensure_unused_owned(
                p.owner,
                &[Kind::FixedCompletion, Kind::FixedCompletionPublication],
            )?;
        }
        let (witness, bytes) = blobs.encode(p.owner, Kind::FixedCompletion, &body)?;
        let record = match &p.completion {
            Some(old) => Record::CompletionRecovered {
                txid: txid.to_byte_array(),
                previous: old.digest,
                witness: witness.clone(),
            },
            None => Record::Completed {
                txid: txid.to_byte_array(),
                witness: witness.clone(),
            },
        };
        self.reserve_journal_records(&[Journal::FixedAct(fixed_acts::Record::Payment(
            record.clone(),
        ))])?;
        if let Some(old) = &p.completion {
            let protected = self.with_journal_index(|i| {
                Ok(i.fixed_acts
                    .live_refs()
                    .into_iter()
                    .cloned()
                    .collect::<Vec<_>>())
            })?;
            blobs.ensure_unreferenced_public_slots(
                p.owner,
                &[Kind::FixedCompletion],
                &protected,
                &[old.clone()],
            )?;
            if old.digest == witness.digest {
                blobs.unlink_retired(old)?;
            }
        } else {
            blobs.reset_unreferenced_owned(p.owner, &[Kind::FixedCompletion])?;
        }
        if blobs
            .install(&witness, &bytes)
            .and_then(|()| self.fixed_payment_record(record))
            .is_err()
        {
            self.require_reopen();
            return Err(LedgerError::ReopenRequired);
        }
        if let Some(old) = &p.completion {
            if old.digest != witness.digest {
                blobs.unlink_retired(old)?;
            }
        }
        if p.completion.as_ref().is_some_and(|old| old != &witness) {
            if let Some(old) = &p.publication {
                blobs.unlink_retired(old)?;
            }
        }
        self.fixed_payment(&txid)?.ok_or_else(invalid)
    }

    pub(crate) fn fixed_completion_payload(&self, txid: &Txid) -> Result<Payload, LedgerError> {
        let p = self.fixed_payment(txid)?.ok_or_else(invalid)?;
        let bytes = self.fixed_read(p.completion.as_ref().ok_or_else(invalid)?)?;
        let payload = Payload::decode(&bytes).map_err(|_| invalid())?;
        let Payload::PsbtWithTerms {
            wallet_id,
            unsigned_txid,
            psbt,
            ..
        } = &payload
        else {
            return Err(invalid());
        };
        let parsed = bitcoin::Psbt::deserialize(psbt).map_err(|_| invalid())?;
        if *wallet_id != p.wallet
            || *unsigned_txid != *txid
            || parsed.unsigned_tx.compute_txid() != *txid
            || parsed.inputs.iter().any(|i| i.tap_key_sig.is_none())
        {
            return Err(invalid());
        }
        Ok(payload)
    }

    /// Replay public completion into SQL, including a database restored to
    /// before this payment. Never create or upgrade a local signing approval.
    pub(crate) fn fixed_project_completion(&mut self, txid: &Txid) -> Result<(), LedgerError> {
        let p = self.fixed_payment(txid)?.ok_or_else(invalid)?;
        self.fixed_public_recovery.insert(*txid);
        let Payload::PsbtWithTerms {
            proposer_slot,
            memo,
            replaces,
            psbt,
            ..
        } = self.fixed_completion_payload(txid)?
        else {
            return Err(invalid());
        };
        let header = Header {
            txid: *txid,
            proposer_slot,
            memo,
            replaces,
        };
        let mut projection = bitcoin::Psbt::deserialize(&psbt).map_err(|_| invalid())?;
        if let Some(cached) = self
            .motion(txid)?
            .and_then(|m| bitcoin::Psbt::deserialize(&m.psbt).ok())
        {
            preserve_output_hints(&mut projection, &cached);
        }
        let psbt = projection.serialize();
        if p.projected
            && self
                .motion(txid)?
                .is_some_and(|m| m.signing_complete && m.psbt == psbt)
            && self
                .proposal_lifecycle(txid)?
                .is_some_and(|s| s.quorum_complete)
        {
            return Ok(());
        }
        if p.private_work_retired || self.fixed_work_closed(txid)? {
            self.reserve_local_execution_sql(
                txid,
                p.owner,
                super::admission::LOCAL_ACTION_SQL_RESERVE,
            )?;
        }
        self.replay_proposal_journal()?;
        self.transaction(|sql| {
            Self::sight(sql, &header, &psbt, FirstSeenFrom::Peer)?;
            sql.execute(
                "UPDATE motions SET psbt=?2,signing_complete=1 WHERE txid=?1",
                rusqlite::params![txid.to_byte_array().as_slice(), psbt],
            )?;
            self.apply_proposal_controls(
                sql,
                &[],
                &[crate::store::proposals::LifecycleJournal::Quorum {
                    txid: txid.to_byte_array(),
                }],
                &[],
            )?;
            Ok(())
        })?;
        self.replay_proposal_journal()?;
        if !p.projected {
            self.fixed_payment_record(Record::Projected {
                txid: txid.to_byte_array(),
            })?;
        }
        Ok(())
    }

    /// Add locally verified output information without replacing the protected
    /// Bitcoin witness, its exact publication, or any signing authorization.
    pub(crate) fn fixed_enrich_completion_projection(
        &self,
        verified: &VerifiedCompletion,
    ) -> Result<(), LedgerError> {
        let txid = verified.psbt().unsigned_tx.compute_txid();
        let payment = self.fixed_payment(&txid)?.ok_or_else(invalid)?;
        if payment.wallet != verified.wallet()
            || payment.configuration != verified.configuration()
            || payment.baseline != verified.baseline()
            || payment.completion.is_none()
        {
            return Err(invalid());
        }
        let stored = self.motion(&txid)?.ok_or_else(invalid)?;
        let mut psbt = bitcoin::Psbt::deserialize(&stored.psbt).map_err(|_| invalid())?;
        if psbt.unsigned_tx != verified.psbt().unsigned_tx {
            return Err(invalid());
        }
        for (output, proven) in psbt.outputs.iter_mut().zip(&verified.psbt().outputs) {
            if !proven.tap_key_origins.is_empty() {
                output.clone_from(proven);
            }
        }
        let bytes = psbt.serialize();
        if bytes != stored.psbt {
            self.store
                .connection
                .execute(
                    "UPDATE motions SET psbt=?2 WHERE txid=?1",
                    rusqlite::params![txid.to_byte_array().as_slice(), bytes],
                )?;
        }
        Ok(())
    }

    pub(crate) fn fixed_save_completion_publication(
        &mut self,
        publication: &crate::table::fixed_completion::Publication,
    ) -> Result<(), LedgerError> {
        let txid = publication.txid();
        let p = self.fixed_payment(&txid)?.ok_or_else(invalid)?;
        if p.completion.as_ref().ok_or_else(invalid)?.digest != publication.witness() {
            return Err(invalid());
        }
        let body = &publication.artifact().seal_json;
        if let Some(reference) = &p.publication {
            if let Ok(held) = self.fixed_read(reference) {
                return if held == *body {
                    Ok(())
                } else {
                    Err(invalid())
                };
            }
            self.fixed_repair_capacity(&txid)?;
        }
        let blobs = self.signing_blobs(false)?;
        let (artifact, bytes) = blobs.encode(p.owner, Kind::FixedCompletionPublication, body)?;
        let record = match &p.publication {
            Some(old) => Record::PublicationRecovered {
                txid: txid.to_byte_array(),
                witness: publication.witness(),
                previous: old.digest,
                artifact: artifact.clone(),
            },
            None => Record::Publication {
                txid: txid.to_byte_array(),
                witness: publication.witness(),
                artifact: artifact.clone(),
            },
        };
        self.reserve_journal_records(&[Journal::FixedAct(fixed_acts::Record::Payment(
            record.clone(),
        ))])?;
        if let Some(old) = &p.publication {
            let protected = self.with_journal_index(|i| {
                Ok(i.fixed_acts
                    .live_refs()
                    .into_iter()
                    .cloned()
                    .collect::<Vec<_>>())
            })?;
            blobs.ensure_unreferenced_public_slots(
                p.owner,
                &[Kind::FixedCompletionPublication],
                &protected,
                &[old.clone()],
            )?;
            if old.digest == artifact.digest {
                blobs.unlink_retired(old)?;
            }
        } else {
            blobs.reset_unreferenced_owned(p.owner, &[Kind::FixedCompletionPublication])?;
        }
        if blobs
            .install(&artifact, &bytes)
            .and_then(|()| self.fixed_payment_record(record))
            .is_err()
        {
            self.require_reopen();
            return Err(LedgerError::ReopenRequired);
        }
        if let Some(old) = &p.publication {
            if old.digest != artifact.digest {
                blobs.unlink_retired(old)?;
            }
        }
        Ok(())
    }

    pub(crate) fn fixed_release_completion(
        &mut self,
        txid: &Txid,
        generation: u64,
    ) -> Result<(), LedgerError> {
        let p = self.fixed_payment(txid)?.ok_or_else(invalid)?;
        if p.released.is_some() {
            return Ok(());
        }
        let witness = p.completion.as_ref().ok_or_else(invalid)?;
        self.fixed_read(witness)?;
        self.fixed_read(p.publication.as_ref().ok_or_else(invalid)?)?;
        self.fixed_payment_record(Record::Released {
            txid: txid.to_byte_array(),
            witness: witness.digest,
            generation,
        })
    }

    pub(crate) fn fixed_enqueue_completion(
        &mut self,
        txid: &Txid,
        row: OutboxRow<'_>,
        artifact: &RetainedArtifact,
        now: u64,
    ) -> Result<(), LedgerError> {
        let p = self.fixed_payment(txid)?.ok_or_else(invalid)?;
        if p.released.is_none()
            || artifact.txid != *txid
            || self.fixed_read(p.publication.as_ref().ok_or_else(invalid)?)? != artifact.seal_json
        {
            return Err(invalid());
        }
        let state = self.proposal_lifecycle(txid)?.ok_or_else(invalid)?;
        if !state.permits_dispatch() || state.chain_suppressed {
            return Err(LedgerError::ProposalClosed);
        }
        self.enqueue_contribution_wrap_scoped(txid, row, artifact, now, Some(p.owner))
    }

    pub(crate) fn fixed_completion_delivery_projected(
        &self,
        txid: &Txid,
    ) -> Result<bool, LedgerError> {
        let p = self.fixed_payment(txid)?.ok_or_else(invalid)?;
        let Some(reference) = p.publication.as_ref().filter(|_| p.released.is_some()) else {
            return Ok(false);
        };
        self.fixed_read(p.completion.as_ref().ok_or_else(invalid)?)?;
        let seal = self.fixed_read(reference)?;
        let generation = self.with_journal_index(|i| {
            Ok(i.admission
                .local_actions
                .get(&p.owner)
                .map(|a| a.generation))
        })?;
        let Some(generation) = generation else {
            return Ok(false);
        };
        self.store.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM retained_artifacts r JOIN musig2_delivery d ON d.logical=r.logical_id
             JOIN local_delivery_consumption c ON c.event_id=d.event
             WHERE r.txid=?1 AND r.seal_json=?2 AND c.txid=?1 AND c.scope=?3 AND c.generation=?4)",
            rusqlite::params![p.txid.as_slice(),seal,p.owner.as_slice(),generation], |r| r.get(0)
        ).map_err(|_|LedgerError::Io)
    }

    /// Retire only superseded private working objects. The complete witness,
    /// original final seal and payment-level recovery credit remain protected.
    pub(crate) fn fixed_retire_private_work(&mut self, txid: &Txid) -> Result<(), LedgerError> {
        self.fixed_project_completion(txid)?; // also requires a readable protected final witness
        let p = self.fixed_payment(txid)?.ok_or_else(invalid)?;
        if p.private_work_retired {
            self.fixed_retire_superseded_deliveries(txid)?;
            self.fixed_settle_public_work(txid)?;
            self.fixed_public_recovery.remove(txid);
            return Ok(());
        }
        if !self.fixed_completion_delivery_projected(txid)? {
            return Err(invalid());
        }
        let capacity = self.fixed_capacity(txid)?;
        let acts = self.with_journal_index(|i| {
            Ok(i.fixed_acts
                .acts
                .iter()
                .filter(|(_, a)| a.txid == txid.to_byte_array())
                .map(|(id, a)| (*id, a.clone()))
                .collect::<Vec<_>>())
        })?;
        let proposers = self.with_journal_index(|i| {
            Ok(i.fixed_acts
                .proposers
                .entries
                .values()
                .filter(|p| p.txid == txid.to_byte_array())
                .cloned()
                .collect::<Vec<_>>())
        })?;
        // The final witness and its delivery are already durable. Retire only
        // superseded attempts to send old contributions; keep every original.
        self.fixed_retire_superseded_deliveries(txid)?;
        self.settle_tally_dependency_scopes(txid)?;
        for (id, _) in &acts {
            self.settle_local_sql_scope(*id)?;
        }
        for p in &proposers {
            self.settle_local_sql_scope(p.id)?;
        }
        self.fixed_payment_record(Record::PrivateWorkRetired {
            txid: txid.to_byte_array(),
        })?;
        let cleanup = (|| -> Result<(), LedgerError> {
            let blobs = self.signing_blobs(false)?;
            for (_, act) in acts {
                for reference in act.refs() {
                    blobs.unlink_retired(reference)?;
                }
                blobs.remove_slots(act.manifest.execution)?;
            }
            for p in proposers {
                for reference in p.refs() {
                    blobs.unlink_retired(reference)?;
                }
                blobs.remove_slots(p.plan.execution)?;
            }
            if let Some(capacity) = capacity {
                for (seat, root) in &capacity.roots {
                    if !capacity.assigned.contains_key(seat) {
                        blobs.unlink_retired(&root.manifest)?;
                        blobs.unlink_retired(&root.evidence)?;
                    }
                }
                for seat in 0..capacity.members {
                    blobs.remove_slots(capacity.owner(seat))?;
                }
            }
            Ok(())
        })();
        if cleanup.is_err() {
            self.require_reopen();
            return Err(LedgerError::ReopenRequired);
        }
        self.fixed_settle_public_work(txid)?;
        self.fixed_public_recovery.remove(txid);
        Ok(())
    }

    fn fixed_retire_superseded_deliveries(&mut self, txid: &Txid) -> Result<(), LedgerError> {
        let key = txid.to_byte_array();
        // Permanent bindings survive private-work retirement and SQL rollback.
        let p = self.fixed_payment(txid)?.ok_or_else(invalid)?;
        let scopes = self.with_journal_index(|i| {
            Ok(i.fixed_acts
                .bindings
                .keys()
                .filter(|(t, _, _)| *t == key)
                .map(|(_, proposer, author)| {
                    crate::store::fixed_capacity::owner(
                        p.wallet,
                        p.configuration,
                        key,
                        *author,
                        *proposer,
                    )
                })
                .chain(
                    i.fixed_acts
                        .proposers
                        .bindings
                        .keys()
                        .filter(|(t, _)| *t == key)
                        .map(|(_, seat)| {
                            crate::store::fixed_capacity::owner(
                                p.wallet,
                                p.configuration,
                                key,
                                *seat,
                                *seat,
                            )
                        }),
                )
                .collect::<Vec<_>>())
        })?;
        let scopes = scopes
            .into_iter()
            .chain(self.with_journal_index(|i| {
                Ok(i.fixed_acts
                    .bindings
                    .iter()
                    .filter(|((txid, _, _), _)| *txid == key)
                    .map(|(_, act)| crate::table::tally_delivery::scope(*act))
                    .collect::<Vec<_>>())
            })?)
            .collect::<Vec<_>>();
        self.transaction(|sql|{
            for scope in scopes {
                sql.execute("INSERT INTO proposal_publications(event_id,txid,is_control,retired)
                    SELECT o.event_id,o.txid,0,1 FROM outbox o JOIN local_delivery_consumption c ON c.event_id=o.event_id
                    WHERE c.scope=?1 AND c.txid=?2 AND o.txid=?2
                    ON CONFLICT(event_id) DO UPDATE SET retired=1",
                    rusqlite::params![scope.as_slice(),key.as_slice()])?;
                sql.execute("DELETE FROM outbox WHERE txid=?2 AND event_id IN
                    (SELECT event_id FROM local_delivery_consumption WHERE scope=?1 AND txid=?2)",
                    rusqlite::params![scope.as_slice(),key.as_slice()])?;
            } Ok(())
        })
    }

    pub(crate) fn fixed_public_recovery_register(&mut self, txid: Txid) {
        self.fixed_public_recovery.insert(txid);
    }
    pub(crate) fn fixed_public_recovery_payment(&self, after: Option<Txid>) -> Option<Txid> {
        after
            .and_then(|id| {
                self.fixed_public_recovery
                    .range((std::ops::Bound::Excluded(id), std::ops::Bound::Unbounded))
                    .next()
            })
            .or_else(|| self.fixed_public_recovery.first())
            .copied()
    }

    /// Recover the exact original from already retained SQL, if present. Its
    /// protected object digest determines identity; SQL arrival order does not.
    pub(crate) fn fixed_retained_completion_original(
        &self,
        txid: &Txid,
    ) -> Result<Option<Vec<u8>>, LedgerError> {
        let p = self.fixed_payment(txid)?.ok_or_else(invalid)?;
        let Some(expected) = &p.publication else {
            return Ok(None);
        };
        let blobs = self.signing_blobs(false)?;
        for original in self.retained_artifacts(txid)? {
            if blobs
                .encode(
                    p.owner,
                    Kind::FixedCompletionPublication,
                    &original.seal_json,
                )
                .is_ok_and(|(reference, _)| &reference == expected)
            {
                return Ok(Some(original.seal_json));
            }
        }
        Ok(None)
    }

    fn fixed_repair_capacity(&mut self, txid: &Txid) -> Result<(), LedgerError> {
        if self.fixed_payment(txid)?.ok_or_else(invalid)?.remaining < BUDGET * 3 / 4 {
            self.fixed_payment_record(Record::RepairCapacity {
                txid: txid.to_byte_array(),
            })?;
        }
        Ok(())
    }

    fn fixed_payment_record(&mut self, record: Record) -> Result<(), LedgerError> {
        let record = Journal::FixedAct(fixed_acts::Record::Payment(record));
        self.reserve_journal_records(&[record.clone()])?;
        self.append_journal_payload(&record.encode().ok_or(LedgerError::Capacity)?)
    }
}
