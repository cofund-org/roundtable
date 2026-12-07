//! Authenticated full-approval repair. Capture all logical admission checks on
//! the original owner, then install exact public bytes before their reference.
use super::*;
use crate::{
    motion::{sign_protocol::Manifest, signing_context::Checked},
    store::{
        fixed_acts::{Act, Authority, Record},
        proposal_journal::Record as Journal,
        signing_blobs::{BlobRef, Blobs, Kind},
    },
    table::fixed_signing::RecoveredApproval,
};
fn invalid() -> LedgerError {
    LedgerError::ContextMismatch
}
struct Input {
    id: [u8; 32],
    record: Option<Journal>,
    expected: Act,
    files: Files,
}
/// Only admission above constructs these exact independently verified files.
pub(super) struct Files {
    blobs: Blobs,
    objects: Vec<(BlobRef, Vec<u8>)>,
}
impl Files {
    pub(super) fn install(&self) -> Result<(), LedgerError> {
        for (reference, bytes) in &self.objects {
            if self.blobs.read(reference).is_ok() {
                continue;
            }
            if self.blobs.read_candidate(reference, true).is_ok() {
                self.blobs.adopt_slot(reference)?;
                continue;
            }
            self.blobs
                .reset_unreferenced_owned(reference.execution, &[reference.kind])?;
            self.blobs.install(reference, bytes)?;
            #[cfg(any(test, feature = "test-support"))]
            match reference.kind {
                Kind::FixedApproval => crate::table::cut::Cut::FixedRecoveredApproval.reached(),
                Kind::FixedPublication => {
                    crate::table::cut::Cut::FixedRecoveredApprovalOriginal.reached()
                }
                _ => {}
            }
        }
        Ok(())
    }
    pub(super) fn matches(&self, record: &Journal) -> bool {
        let Journal::FixedAct(Record::Recovered {
            prepared,
            result,
            artifact,
            ..
        }) = record
        else {
            return false;
        };
        let expected = match prepared.as_deref() {
            Some(Record::Prepared {
                manifest, evidence, ..
            }) => vec![result, artifact, manifest, evidence],
            None => vec![result, artifact],
            _ => return false,
        };
        self.objects.len() == expected.len()
            && self
                .objects
                .iter()
                .zip(expected)
                .all(|((got, _), expected)| got == expected)
    }
}
impl Ledger {
    pub(crate) fn approval_recovery_complete(
        &self,
        checked: &Checked,
        recovery: &RecoveredApproval,
    ) -> Result<bool, LedgerError> {
        let input = self.capture_approval_recovery(checked, recovery)?;
        Ok(input.record.is_none()
            && input
                .files
                .objects
                .iter()
                .all(|(reference, _)| input.files.blobs.read(reference).is_ok()))
    }
    pub(crate) fn fixed_recover_approval(
        &mut self,
        checked: &Checked,
        recovery: &RecoveredApproval,
    ) -> Result<Act, LedgerError> {
        let input = self.capture_approval_recovery(checked, recovery)?;
        if let Some(record) = &input.record {
            self.reserve_journal_records(std::slice::from_ref(record))?;
        }
        if input.files.install().is_err() {
            self.require_reopen();
            return Err(LedgerError::ReopenRequired);
        }
        if let Some(Journal::FixedAct(record)) = input.record {
            self.fixed_record(record)?;
            #[cfg(any(test, feature = "test-support"))]
            crate::table::cut::Cut::FixedRecoveredApprovalRecord.reached();
        }
        let act = self.fixed_act(input.id)?;
        if act != input.expected {
            self.require_reopen();
            return Err(LedgerError::ReopenRequired);
        }
        Ok(act)
    }
    fn capture_approval_recovery(
        &self,
        checked: &Checked,
        recovery: &RecoveredApproval,
    ) -> Result<Input, LedgerError> {
        let plan = recovery.plan();
        let id = plan.id().map_err(|_| invalid())?;
        let txid = checked.manifest().proposal.txid().map_err(|_| invalid())?;
        let author = plan.author;
        if plan != &checked.plan(author, &plan.groups).map_err(|_| invalid())?
            || recovery.artifact().txid != txid
        {
            return Err(invalid());
        }
        let auth = self.exact_authorization(&txid)?.ok_or_else(invalid)?;
        let payment = self.fixed_payment(&txid)?.ok_or_else(invalid)?;
        if auth.recovered
            || auth.state == LatchState::Released
            || payment.completion.is_some()
            || auth.baseline_commitment != checked.baseline()
            || auth.review_commitment != checked.review_commitment()
            || payment.seat != author
            || payment.baseline != checked.baseline()
            || self.fixed_work_closed(&txid)?
        {
            return Err(invalid());
        }
        let capacity = self.fixed_capacity(&txid)?.ok_or_else(invalid)?;
        if let Some(held) = self.fixed_session_manifest(&txid, checked.profile().proposer)? {
            if Manifest::decode(&held)
                .map_err(|_| invalid())?
                .id()
                .map_err(|_| invalid())?
                != checked.id()
            {
                return Err(invalid());
            }
        }
        let owner = capacity.owner(checked.profile().proposer);
        let held = self.with_journal_index(|i| Ok(i.fixed_acts.acts.get(&id).cloned()))?;
        if held
            .as_ref()
            .is_some_and(|a| a.plan != *plan || a.authority.incarnation != auth.incarnation)
        {
            return Err(invalid());
        }
        let blobs = self.signing_blobs(false)?;
        let (result, result_bytes) = blobs.encode(owner, Kind::FixedApproval, recovery.body())?;
        let (artifact, artifact_bytes) = blobs.encode(
            owner,
            Kind::FixedPublication,
            &recovery.artifact().seal_json,
        )?;
        if held.as_ref().is_some_and(|a| {
            a.result.as_ref().is_some_and(|r| r != &result)
                || a.publication.as_ref().is_some_and(|r| r != &artifact)
        }) {
            return Err(invalid());
        }
        let mut files = vec![
            (result.clone(), result_bytes),
            (artifact.clone(), artifact_bytes),
        ];
        let prepared = if let Some(a) = &held {
            self.fixed_check_authority(a)?;
            self.fixed_validate_plan(a)?;
            None
        } else {
            let body = checked.manifest().encode().map_err(|_| invalid())?;
            let evidence = match capacity.roots.get(&checked.profile().proposer) {
                Some(r) => self.fixed_read(&r.evidence)?,
                None => body.clone(),
            };
            let (manifest, bytes) = blobs.encode(owner, Kind::FixedManifest, &body)?;
            files.push((manifest.clone(), bytes));
            let (evidence, bytes) = blobs.encode(owner, Kind::FixedEvidence, &evidence)?;
            files.push((evidence.clone(), bytes));
            Some(Box::new(Record::Prepared {
                tally_profile: checked.manifest().version().map_err(|_| invalid())? == 2,
                txid: txid.to_byte_array(),
                proposer: checked.profile().proposer,
                participants: checked.manifest().groups.iter().fold(0, |m, g| m | g.mask),
                payment_facts: checked.payment_facts(),
                plan: plan.clone(),
                authority: Authority {
                    baseline: auth.baseline_commitment,
                    review: auth.review_commitment,
                    incarnation: auth.incarnation,
                },
                manifest,
                evidence,
            }))
        };
        let record = Record::Recovered {
            act: id,
            prepared,
            result,
            artifact,
        };
        let already = held
            .as_ref()
            .is_some_and(|a| a.result.is_some() && a.publication.is_some());
        let record = (!already).then_some(Journal::FixedAct(record));
        let expected = if let Some(record) = &record {
            self.with_journal_index(|index| {
                let mut next = index.preview(std::slice::from_ref(record));
                next.absorb(record.clone()).ok_or_else(invalid)?;
                next.fixed_acts.acts.get(&id).cloned().ok_or_else(invalid)
            })?
        } else {
            held.ok_or_else(invalid)?
        };
        Ok(Input {
            id,
            record,
            expected,
            files: Files {
                blobs,
                objects: files,
            },
        })
    }
}

#[path = "fixed_approval_recovery_async.rs"]
mod asynchronous;
pub(crate) use asynchronous::{FileReceipt, FileRepair, Flight};
