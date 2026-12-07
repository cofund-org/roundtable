//! Immutable public-plan/result persistence for proposer-fixed approvals.
use super::*;
use crate::motion::{
    sign_protocol::{Manifest, Plan},
    signing_context::{Checked, VerifiedApproval},
};
use crate::store::{
    fixed_acts::{Act, Record},
    proposal_journal::Record as Journal,
    signing_blobs::{BlobRef, Kind},
};

fn invalid() -> LedgerError {
    LedgerError::ContextMismatch
}

/// How long a chain check lets this device sign or broadcast a payment.
#[cfg(not(test))]
const CHAIN_CHECK_LIFETIME: std::time::Duration = std::time::Duration::from_secs(30);
/// Unit tests run chain checks and signing as logical steps, and a loaded
/// machine can stretch the real time between two steps past 30 seconds, which
/// silently skipped signing. Here a check lasts for the test; tests make one
/// stale by recording an ineligible check.
#[cfg(test)]
const CHAIN_CHECK_LIFETIME: std::time::Duration = std::time::Duration::from_secs(24 * 3600);
/// A compute turn is not started under a chain check with less than this left.
/// The authority recheck inside the computation keeps the whole lifetime and
/// still spends the component when it fails. This margin only keeps a turn
/// from starting under a check that can run out before that recheck is reached.
const CHAIN_CHECK_COMPUTE_MARGIN: std::time::Duration = std::time::Duration::from_millis(500);

/// A check of this age still stands, and has less than `margin` left.
fn chain_check_lapsing(
    age: std::time::Duration,
    lifetime: std::time::Duration,
    margin: std::time::Duration,
) -> bool {
    age < lifetime && lifetime - age < margin
}

impl Ledger {
    pub(super) fn refresh_fixed_projection(
        &self,
        index: &crate::store::proposal_journal::JournalIndex,
    ) -> Result<(), LedgerError> {
        for p in index.fixed_acts.payments.payments.values() {
            let approved = index
                .authorization(&Txid::from_byte_array(p.txid))
                .is_some_and(|a| {
                    !a.recovered && a.state != crate::store::latch::LatchState::Released
                });
            self.store.connection.execute("INSERT INTO temp.journal_musig2(txid,approved,fenced,attention) VALUES(?1,?2,0,0)
                ON CONFLICT(txid) DO UPDATE SET approved=excluded.approved,fenced=0,attention=0 WHERE approved<>excluded.approved OR fenced<>0 OR attention<>0",
                rusqlite::params![p.txid.as_slice(),approved])?;
        }
        Ok(())
    }
    /// Record a chain check for `txid`. Signing needs one no older than
    /// `CHAIN_CHECK_LIFETIME`; an ineligible check removes it at once.
    pub(crate) fn musig2_chain_checked(&self, txid: Txid, eligible: bool) {
        #[cfg(test)]
        self.musig2_chain_lapsing.borrow_mut().remove(&txid);
        let mut cache = self.musig2_chain.borrow_mut();
        if let Some(at) = eligible
            .then(crate::elapsed::Observation::now)
            .and_then(Result::ok)
        {
            cache.insert(txid, at);
        } else {
            cache.remove(&txid);
        }
    }
    pub(crate) fn musig2_chain_fresh(&self, txid: &Txid) -> bool {
        let mut cache = self.musig2_chain.borrow_mut();
        let fresh = cache
            .get(txid)
            .is_some_and(|at| at.elapsed().is_ok_and(|age| age < CHAIN_CHECK_LIFETIME));
        if !fresh {
            cache.remove(txid);
        }
        fresh
    }
    /// A chain check for `txid` still stands and is about to lapse. A compute
    /// turn waits for the host's next check; nothing is refused, spent or
    /// renewed. A missing or lapsed check answers `false`, so the ordinary
    /// authority gates decide, as they do for an ineligible check.
    pub(crate) fn musig2_chain_lapsing(&self, txid: &Txid) -> bool {
        let cache = self.musig2_chain.borrow();
        #[cfg(test)]
        if self.musig2_chain_lapsing.borrow().contains(txid) {
            return cache.contains_key(txid);
        }
        cache.get(txid).is_some_and(|at| {
            at.elapsed().is_ok_and(|age| {
                chain_check_lapsing(age, CHAIN_CHECK_LIFETIME, CHAIN_CHECK_COMPUTE_MARGIN)
            })
        })
    }
    /// Mark the standing check for `txid` as about to lapse, or clear the mark.
    #[cfg(test)]
    pub(crate) fn musig2_chain_test_lapsing(&self, txid: Txid, lapsing: bool) {
        let mut marks = self.musig2_chain_lapsing.borrow_mut();
        if lapsing {
            marks.insert(txid);
        } else {
            marks.remove(&txid);
        }
    }

    /// Advisory local execution result only. This cache cannot approve, stop,
    /// restart or close a signing session and is never populated from a peer.
    pub(crate) fn fixed_marker_wait(
        &self,
        txid: &Txid,
        unavailable: bool,
    ) -> Result<(), LedgerError> {
        if unavailable {
            self.musig2_set_status(txid, Some("local_marker_unavailable"))
        } else if self.musig2_status(txid)?.as_deref() == Some("local_marker_unavailable") {
            self.musig2_set_status(txid, None)
        } else {
            Ok(())
        }
    }
    /// Advisory local result only, like the marker wait: this payment's own
    /// work failed on this device. It grants or removes no authority, is never
    /// set by a peer, and clears the next time the payment's work succeeds.
    pub(crate) fn fixed_payment_fault(&self, txid: &Txid, failed: bool) -> Result<(), LedgerError> {
        if failed {
            self.musig2_set_status(txid, Some("local_payment_fault"))
        } else if self.musig2_status(txid)?.as_deref() == Some("local_payment_fault") {
            self.musig2_set_status(txid, None)
        } else {
            Ok(())
        }
    }
    #[cfg(test)]
    pub(crate) fn fixed_test_journal(&self) -> crate::store::proposal_journal::JournalIndex {
        self.with_journal_index(|i| Ok(i.clone())).unwrap()
    }
    #[cfg(test)]
    pub(crate) fn fixed_test_fill_journal_capacity(&mut self) {
        self.log_capacity = self
            .with_journal_index(|i| {
                Ok(i.journal_bytes()
                    + i.pending_completion_bytes
                    + i.fixed_acts.reserved
                    + i.signing_delivery.reserved
                    + i.admission.reserved
                    + i.tally_notice_reserved())
            })
            .unwrap();
    }
    pub(crate) fn fixed_has_consumption(&self, txid: &Txid) -> Result<bool, LedgerError> {
        self.with_journal_index(|i| Ok(i.fixed_acts.consumed_txids.contains(&txid.to_byte_array())))
    }
    pub(crate) fn fixed_act(&self, id: [u8; 32]) -> Result<Act, LedgerError> {
        self.fixed_act_lookup(id)?.ok_or_else(invalid)
    }
    pub(crate) fn fixed_act_lookup(&self, id: [u8; 32]) -> Result<Option<Act>, LedgerError> {
        self.with_journal_index(|i| Ok(i.fixed_acts.acts.get(&id).cloned()))
    }

    /// One SQL candidate for read-only public attribution after private-work
    /// retirement. The caller must authenticate the seal and verify its exact
    /// contribution. This is never a release receipt or signing permission.
    pub(crate) fn tally_retired_approval_original(
        &self,
        txid: &Txid,
        proposer: u8,
        plan: &Plan,
    ) -> Result<Option<Vec<u8>>, LedgerError> {
        let key = txid.to_byte_array();
        let id = plan.id().map_err(|_| invalid())?;
        let scope = self.with_journal_index(|i| {
            let Some(payment) = i.fixed_acts.payments.payments.get(&key) else {
                return Ok(None);
            };
            if !payment.private_work_retired
                || payment.completion.is_none()
                || payment.released.is_none()
                || i.fixed_acts.bindings.get(&(key, proposer, plan.author)) != Some(&id)
            {
                return Ok(None);
            }
            Ok(Some(crate::store::fixed_capacity::owner(
                payment.wallet,
                payment.configuration,
                key,
                plan.author,
                proposer,
            )))
        })?;
        let Some(scope) = scope else {
            return Ok(None);
        };
        // The indexed child scope owns one approval original. Do not scan all
        // payment history or treat an ambiguous SQL projection as attribution.
        let mut query = self
            .store
            .connection
            .prepare(
                "SELECT DISTINCT r.seal_json FROM local_delivery_consumption c
             JOIN musig2_delivery d ON d.event=c.event_id
             JOIN retained_artifacts r ON r.logical_id=d.logical
             WHERE c.scope=?1 AND c.generation=1 AND c.txid=?2 AND r.txid=?2 LIMIT 2",
            )?;
        let mut rows = query
            .query_map(rusqlite::params![scope.as_slice(), key.as_slice()], |row| {
                row.get::<_, Vec<u8>>(0)
            })?;
        let candidate = rows.next().transpose()?;
        if rows
            .next()
            .transpose()?
            .is_some()
        {
            return Err(invalid());
        }
        Ok(candidate)
    }

    /// A delivery row is not signing authority. Only an exact original saved
    /// by a protected release may cross the wallet's serialized send gate.
    pub(crate) fn fixed_original_released(
        &self,
        artifact: &RetainedArtifact,
    ) -> Result<bool, LedgerError> {
        if self.tally_dependency_released(artifact)? {
            return Ok(true);
        }
        let key = artifact.txid.to_byte_array();
        let (singles, bundles) = self.with_journal_index(|i| {
            let mut singles = i
                .fixed_acts
                .acts
                .values()
                .filter(|a| a.txid == key && a.released.is_some())
                .filter_map(|a| a.publication.clone())
                .collect::<Vec<_>>();
            if let Some(p) = i.fixed_acts.payments.payments.get(&key) {
                if p.released.is_some() {
                    singles.extend(p.publication.clone());
                }
            }
            let bundles = i
                .fixed_acts
                .proposers
                .entries
                .values()
                .filter(|p| p.txid == key && p.released.is_some())
                .filter_map(|p| p.originals.clone())
                .collect::<Vec<_>>();
            Ok((singles, bundles))
        })?;
        for r in singles {
            if self.fixed_read(&r)? == artifact.seal_json {
                return Ok(true);
            }
        }
        for r in bundles {
            let seals = crate::table::fixed_proposing::decode_originals(&self.fixed_read(&r)?)
                .map_err(|_| invalid())?;
            if seals.iter().any(|s| *s == artifact.seal_json) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(crate) fn fixed_local_work_prepared(
        &self,
        txid: &Txid,
        author: u8,
    ) -> Result<bool, LedgerError> {
        self.with_journal_index(|i| {
            Ok(i.fixed_acts
                .acts
                .values()
                .any(|a| a.txid == txid.to_byte_array() && a.plan.author == author)
                || i.fixed_acts
                    .proposers
                    .entries
                    .values()
                    .any(|p| p.txid == txid.to_byte_array() && p.seat == author))
        })
    }
    pub(crate) fn fixed_local_delivery(
        &self,
        txid: &Txid,
        author: bitcoin::secp256k1::XOnlyPublicKey,
    ) -> Result<(bool, bool), LedgerError> {
        self.store.connection.query_row("SELECT COALESCE(MAX(o.event_id IS NOT NULL),0),COUNT(*)>0 AND MIN(d.accepted)=1
            FROM retained_artifacts r JOIN musig2_delivery d ON d.logical=r.logical_id LEFT JOIN outbox o ON o.event_id=d.event
            LEFT JOIN proposal_publications p ON p.event_id=d.event
            WHERE r.txid=?1 AND r.author=?2 AND COALESCE(p.retired,0)=0",rusqlite::params![txid.to_byte_array().as_slice(),author.serialize().as_slice()],
            |r|Ok((r.get(0)?,r.get(1)?))).map_err(|_|LedgerError::Io)
    }

    pub(crate) fn fixed_owned_signatures(
        &self,
        txid: &Txid,
        author: u8,
    ) -> Result<Vec<(BlobRef, Option<BlobRef>)>, LedgerError> {
        self.with_journal_index(|i| {
            Ok(i.fixed_acts
                .acts
                .values()
                .filter(|a| a.txid == txid.to_byte_array() && a.plan.author == author)
                .filter_map(|a| {
                    a.result
                        .as_ref()
                        .map(|r| (a.manifest.clone(), Some(r.clone())))
                })
                .chain(
                    i.fixed_acts
                        .proposers
                        .entries
                        .values()
                        .filter(|p| p.txid == txid.to_byte_array() && p.seat == author)
                        .filter_map(|p| p.manifest.as_ref().map(|m| (m.clone(), None))),
                )
                .collect())
        })
    }

    pub(crate) fn fixed_read(&self, reference: &BlobRef) -> Result<Vec<u8>, LedgerError> {
        let blobs = self.signing_blobs(false)?;
        if reference.kind == Kind::FixedManifest {
            return self
                .manifest_file_cache
                .borrow_mut()
                .read(&blobs, reference);
        }
        if reference.kind == Kind::TallyDependencies {
            return self
                .dependency_file_cache
                .borrow_mut()
                .read(&blobs, reference);
        }
        blobs.read(reference)
    }

    pub(crate) fn fixed_check_authority(&self, act: &Act) -> Result<(), LedgerError> {
        use roundtable_core::store::signing_read::{check_exact, Refusal};
        let txid = Txid::from_byte_array(act.txid);
        let closed = self.fixed_work_closed(&txid)?;
        // Preserve short-circuit refusal before attempting further reads.
        let auth = if closed {
            None
        } else {
            self.exact_authorization(&txid)?
        };
        check_exact(act, closed, auth.as_ref()).map_err(|error| match error {
            Refusal::WorkClosed => LedgerError::ProposalClosed,
            _ => invalid(),
        })
    }

    /// All public bytes and future result/publication slots are durable before
    /// a nonce can be claimed. Repeating this call returns only the exact plan.
    pub(crate) fn fixed_prepare_act(
        &mut self,
        checked: &Checked,
        author: u8,
        groups: &[u32],
        evidence: &[u8],
    ) -> Result<Act, LedgerError> {
        self.check_durable()?;
        let input =
            super::fixed_act_preparation::Input::capture(checked, author, groups, evidence)?;
        if let Some(held) = input.existing(self)? {
            return Ok(held);
        }
        input.authority(self)?;
        self.fixed_prepare_signing_payment(input.txid, &input.profile, input.baseline, author)?;
        let prepared = input.prepare(self)?;
        self.reserve_journal_records(&[Journal::FixedAct(prepared.record.clone())])?;
        let Record::Prepared {
            manifest, evidence, ..
        } = &prepared.record
        else {
            unreachable!()
        };
        if prepared
            .blobs
            .install(manifest, &prepared.manifest)
            .and_then(|()| prepared.blobs.install(evidence, &prepared.evidence))
            .and_then(|()| self.fixed_record(prepared.record))
            .is_err()
        {
            self.require_reopen();
            return Err(LedgerError::ReopenRequired);
        }
        self.fixed_act(input.id)
    }

    /// Recompute the complete plan from the immutable recorded object. Public
    /// inbox replacements or changed slot contents cannot redirect recovery.
    pub(crate) fn fixed_validate_plan(&self, act: &Act) -> Result<Manifest, LedgerError> {
        let manifest = Manifest::decode(&self.fixed_read(&act.manifest)?).map_err(|_| invalid())?;
        if manifest.groups.iter().fold(0, |m, g| m | g.mask) != act.participants
            || !act.plan.matches_manifest(&manifest)
            || manifest
                .proposal
                .txid()
                .map_err(|_| invalid())?
                .to_byte_array()
                != act.txid
            || manifest.proposal.proposer != act.proposer
        {
            return Err(invalid());
        }
        Ok(manifest)
    }

    pub(super) fn fixed_approval_body(
        &self,
        id: [u8; 32],
        verified: &VerifiedApproval,
    ) -> Result<(Act, Vec<u8>), LedgerError> {
        self.check_durable()?;
        let act = self.fixed_act(id)?;
        self.fixed_check_authority(&act)?;
        let manifest = self.fixed_validate_plan(&act)?;
        let approval = verified.approval();
        let expected = manifest
            .plan(verified.facts(), approval.author, &approval.selected())
            .map_err(|_| invalid())?;
        if expected != act.plan
            || expected.id().map_err(|_| invalid())? != id
            || approval.manifest != act.plan.manifest
        {
            return Err(invalid());
        }
        let body = approval.encode().map_err(|_| invalid())?;
        if let Some(result) = &act.result {
            if self.fixed_read(result)? != body {
                return Err(invalid());
            }
        }
        Ok((act, body))
    }

    pub(crate) fn fixed_save_approval(
        &mut self,
        id: [u8; 32],
        verified: &VerifiedApproval,
    ) -> Result<Act, LedgerError> {
        let (act, body) = self.fixed_approval_body(id, verified)?;
        if act.result.is_some() {
            return Ok(act);
        }
        let blobs = self.signing_blobs(false)?;
        let (result, bytes) = blobs.encode(act.manifest.execution, Kind::FixedApproval, &body)?;
        let record = Record::Signed {
            act: id,
            result: result.clone(),
        };
        // The journal fold independently checks every exact claim receipt.
        self.reserve_journal_records(&[Journal::FixedAct(record.clone())])?;
        blobs.reset_unreferenced_owned(act.manifest.execution, &[Kind::FixedApproval])?;
        if blobs
            .install(&result, &bytes)
            .and_then(|()| self.fixed_record(record))
            .is_err()
        {
            self.require_reopen();
            return Err(LedgerError::ReopenRequired);
        }
        self.fixed_act(id)
    }

    pub(crate) fn fixed_save_publication(
        &mut self,
        publication: &crate::table::fixed_signing::Publication,
    ) -> Result<BlobRef, LedgerError> {
        let id = publication.act();
        let body = publication.artifact().seal_json.as_slice();
        let act = self.fixed_act(id)?;
        self.fixed_check_authority(&act)?;
        if act.result.is_none() || body.is_empty() {
            return Err(invalid());
        }
        if let Some(reference) = act.publication {
            if self.fixed_read(&reference)? != body {
                return Err(invalid());
            }
            return Ok(reference);
        }
        let blobs = self.signing_blobs(false)?;
        let (artifact, bytes) =
            blobs.encode(act.manifest.execution, Kind::FixedPublication, body)?;
        let record = Record::Publication {
            act: id,
            artifact: artifact.clone(),
        };
        self.reserve_journal_records(&[Journal::FixedAct(record.clone())])?;
        blobs.reset_unreferenced_owned(act.manifest.execution, &[Kind::FixedPublication])?;
        if blobs
            .install(&artifact, &bytes)
            .and_then(|()| self.fixed_record(record))
            .is_err()
        {
            self.require_reopen();
            return Err(LedgerError::ReopenRequired);
        }
        Ok(artifact)
    }

    /// The caller also checks current lifecycle/chain/send authority and the
    /// saved envelope's correspondence to the saved approval before egress.
    pub(crate) fn fixed_release(
        &mut self,
        id: [u8; 32],
        generation: u64,
    ) -> Result<(), LedgerError> {
        let act = self.fixed_act(id)?;
        self.fixed_check_authority(&act)?;
        if let Some(old) = act.released {
            return if old == generation {
                Ok(())
            } else {
                Err(invalid())
            };
        }
        self.fixed_read(act.result.as_ref().ok_or_else(invalid)?)?;
        self.fixed_read(act.publication.as_ref().ok_or_else(invalid)?)?;
        // The journal fold enforces this too; checking here names the refusal.
        if !self.fixed_claims_stand(&act, id)? {
            return Err(invalid());
        }
        self.fixed_record(Record::Released {
            act: id,
            generation,
        })
    }

    /// Whether an act's nonce positions still stand for its own context, so
    /// its saved result may leave this device.
    pub(crate) fn fixed_claims_stand(&self, act: &Act, id: [u8; 32]) -> Result<bool, LedgerError> {
        if act.tally_profile {
            return self.with_journal_index(|i| Ok(i.tally_result_claims_stand(act, id)));
        }
        let Some(claims) = act.native_claims() else {
            return Ok(false);
        };
        Ok(self
            .nonce_windows()?
            .stand_for(&claims, act.plan.manifest, id))
    }

    pub(super) fn fixed_record(&mut self, record: Record) -> Result<(), LedgerError> {
        let record = Journal::FixedAct(record);
        self.reserve_journal_records(&[record.clone()])?;
        self.append_journal_payload(&record.encode().ok_or(LedgerError::Capacity)?)
    }

    pub(crate) fn fixed_plan_is_current(&self, plan: &Plan) -> Result<bool, LedgerError> {
        let id = plan.id().map_err(|_| invalid())?;
        let act = self.fixed_act(id)?;
        if act.plan != *plan
            || act.result.is_some()
            || self
                .fixed_payment(&Txid::from_byte_array(act.txid))?
                .is_some_and(|p| p.completion.is_some())
        {
            return Ok(false);
        }
        self.fixed_check_authority(&act)?;
        self.fixed_validate_plan(&act)?;
        Ok(true)
    }

    /// Project only the exact saved approval seal. The original is retained in
    /// the same SQL transaction as its outgoing obligation and capacity charge.
    pub(crate) fn fixed_enqueue_approval(
        &mut self,
        id: [u8; 32],
        row: OutboxRow<'_>,
        artifact: &RetainedArtifact,
        now: u64,
    ) -> Result<(), LedgerError> {
        let act = self.fixed_act(id)?;
        self.fixed_check_authority(&act)?;
        let txid = Txid::from_byte_array(act.txid);
        if act.released.is_none()
            || artifact.txid != txid
            || self.fixed_read(act.publication.as_ref().ok_or_else(invalid)?)? != artifact.seal_json
        {
            return Err(invalid());
        }
        let state = self.proposal_lifecycle(&txid)?.ok_or_else(invalid)?;
        if !state.permits_dispatch()
            || !state.permits_contribution_publication()
            || state.chain_suppressed
        {
            return Err(LedgerError::ProposalClosed);
        }
        self.enqueue_contribution_wrap_scoped(
            &txid,
            row,
            artifact,
            now,
            Some(act.manifest.execution),
        )
    }

    /// A saved result or a release record alone is insufficient: the exact
    /// original must have reached retained SQL through this act's own credit.
    pub(crate) fn fixed_delivery_projected(&self, id: [u8; 32]) -> Result<bool, LedgerError> {
        let act = self.fixed_act(id)?;
        let Some(publication) = act.publication.as_ref().filter(|_| act.released.is_some()) else {
            return Ok(false);
        };
        let seal = self.fixed_read(publication)?;
        let generation = 1u64;
        self.store
            .connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM retained_artifacts r
             JOIN musig2_delivery d ON d.logical=r.logical_id
             JOIN local_delivery_consumption c ON c.event_id=d.event
             WHERE r.txid=?1 AND r.seal_json=?2 AND c.txid=?1 AND c.scope=?3 AND c.generation=?4)",
                rusqlite::params![
                    act.txid.as_slice(),
                    seal,
                    act.manifest.execution.as_slice(),
                    generation
                ],
                |row| row.get(0),
            )
            .map_err(|_| LedgerError::Io)
    }

    /// This promise owns one approval seal and its initial delivery, not every
    /// other member's fragments for the same payment. Actual SQL bytes remain
    /// globally counted by the resource scanner.
    #[cfg(test)]
    pub(crate) fn fixed_delivery_retained_charge(&self, id: [u8; 32]) -> Result<u64, LedgerError> {
        let (txid, scope) = self.with_journal_index(|i| {
            i.fixed_acts
                .acts
                .get(&id)
                .map(|a| (a.txid, a.manifest.execution))
                .or_else(|| {
                    i.fixed_acts
                        .proposers
                        .entries
                        .get(&id)
                        .map(|p| (p.txid, p.plan.execution))
                })
                .ok_or_else(invalid)
        })?;
        let seals: u64 = self.store.connection.query_row(
            "SELECT COALESCE(SUM(length(r.seal_json)),0) FROM retained_artifacts r
             WHERE r.txid=?2 AND r.logical_id IN (SELECT d.logical FROM musig2_delivery d
             JOIN local_delivery_consumption c ON c.event_id=d.event WHERE c.scope=?1 AND c.txid=?2)",
            rusqlite::params![scope.as_slice(),txid.as_slice()], |row|row.get(0)
        )?;
        let outgoing: u64 = self
            .store
            .connection
            .query_row(
                "SELECT COALESCE(SUM(length(o.event_json)),0) FROM outbox o
             JOIN local_delivery_consumption c ON c.event_id=o.event_id
             WHERE c.scope=?1 AND c.txid=?2",
                rusqlite::params![scope.as_slice(), txid.as_slice()],
                |row| row.get(0),
            )?;
        outgoing
            .checked_add(seals)
            .and_then(|n| n.checked_add(32 * 1024))
            .ok_or(LedgerError::Capacity)
    }
}

#[cfg(test)]
mod chain_check_tests {
    use super::chain_check_lapsing;
    use std::time::Duration;

    #[test]
    fn chain_check_lapsing_covers_only_the_final_margin_of_a_standing_check() {
        let (lifetime, margin) = (Duration::from_secs(30), Duration::from_millis(500));
        let at = |ms| chain_check_lapsing(Duration::from_millis(ms), lifetime, margin);
        assert!(!at(0));
        assert!(!at(29_499));
        // Exactly the margin left is still enough; anything less waits.
        assert!(!at(29_500));
        assert!(at(29_501));
        assert!(at(29_999));
        // A lapsed check is not a wait. The authority gates refuse it.
        assert!(!at(30_000));
        assert!(!at(90_000));
        // A margin as long as the lifetime never reports a fresh check usable.
        assert!(chain_check_lapsing(
            Duration::ZERO,
            lifetime,
            lifetime + margin
        ));
    }
}
