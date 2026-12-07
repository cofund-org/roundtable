use super::*;
use crate::motion::signing_layout::Profile;
use crate::store::{
    fixed_acts::Record, fixed_capacity::Capacity, proposal_journal::Record as Journal,
    resource_budget::Charge,
};

impl Ledger {
    pub(crate) fn fixed_work_closed(&self, txid: &Txid) -> Result<bool, LedgerError> {
        self.with_journal_index(|i| Ok(i.fixed_acts.closed.contains(&txid.to_byte_array())))
    }
    pub(crate) fn fixed_closed_cleanup_pending(&self, txid: &Txid) -> Result<bool, LedgerError> {
        self.with_journal_index(|i| Ok(i.fixed_acts.closed_cleanup.contains(&txid.to_byte_array())))
    }
    /// One payment per scheduler turn. Delete reservation slots, never saved
    /// objects, owner claims or originals. A crash repeats these idempotent
    /// removals until the protected cleanup receipt is appended.
    pub(crate) fn fixed_finish_closed_work(&mut self, txid: &Txid) -> Result<(), LedgerError> {
        if !self.fixed_closed_cleanup_pending(txid)? {
            return Ok(());
        }
        let payment = self
            .fixed_payment(txid)?
            .ok_or(LedgerError::ContextMismatch)?;
        let capacity = self.fixed_capacity(txid)?;
        let record = Journal::FixedAct(Record::ClosedFilesRetired {
            txid: txid.to_byte_array(),
        });
        self.reserve_journal_records(std::slice::from_ref(&record))?;
        self.settle_tally_dependency_scopes(txid)?;
        let cleanup = (|| {
            let blobs = self.signing_blobs(false)?;
            if let Some(c) = capacity {
                for seat in 0..c.members {
                    blobs.remove_slots(c.owner(seat))?;
                }
            }
            blobs.remove_slots(payment.owner)?;
            #[cfg(any(test, feature = "test-support"))]
            crate::table::cut::Cut::FixedClosedSlotsRemoved.reached();
            self.append_journal_payload(&record.encode().ok_or(LedgerError::Capacity)?)
        })();
        if cleanup.is_err() {
            self.require_reopen();
            return Err(LedgerError::ReopenRequired);
        }
        #[cfg(any(test, feature = "test-support"))]
        crate::table::cut::Cut::FixedClosedFilesRetired.reached();
        Ok(())
    }
    /// Later sessions belong to the admitted payment and use its preallocated
    /// capsules. Retain every authenticated original with the manifest.
    pub(crate) fn fixed_register_child_manifest(
        &mut self,
        checked: &crate::motion::signing_context::Checked,
        originals: &[Vec<u8>],
    ) -> Result<(), LedgerError> {
        let txid = checked
            .manifest()
            .proposal
            .txid()
            .map_err(|_| LedgerError::ContextMismatch)?;
        let c = self
            .fixed_capacity(&txid)?
            .ok_or(LedgerError::ContextMismatch)?;
        if self.fixed_work_closed(&txid)? {
            return Err(LedgerError::ProposalClosed);
        }
        let proposer = checked.profile().proposer;
        let p = self
            .fixed_payment(&txid)?
            .ok_or(LedgerError::ContextMismatch)?;
        let auth = self
            .exact_authorization(&txid)?
            .ok_or(LedgerError::ContextMismatch)?;
        if c.members as usize != checked.profile().owners.len()
            || proposer == c.author
            || proposer >= c.members
            || c.assigned.contains_key(&proposer)
            || p.completion.is_some()
            || auth.recovered
            || auth.state == crate::store::latch::LatchState::Released
            || auth.baseline_commitment != checked.baseline()
            || auth.review_commitment != checked.review_commitment()
            || auth.baseline_commitment != p.baseline
            || checked.profile().wallet != c.wallet
            || checked.profile().configuration != c.configuration
        {
            return Err(LedgerError::ContextMismatch);
        }
        let body = checked
            .manifest()
            .encode()
            .map_err(|_| LedgerError::Capacity)?;
        if let Some(root) = c.roots.get(&proposer) {
            return if root.id == checked.id()
                && root.participants
                    == checked
                        .manifest()
                        .groups
                        .iter()
                        .fold(0, |mask, group| mask | group.mask)
                && self.fixed_read(&root.manifest)? == body
            {
                Ok(())
            } else {
                Err(LedgerError::ContextMismatch)
            };
        }
        if originals.is_empty() || originals.len() > crate::motion::sign_protocol::MAX_FRAGMENTS {
            return Err(LedgerError::ContextMismatch);
        }
        let mut evidence = b"RTFP1".to_vec();
        evidence.push(originals.len() as u8);
        for original in originals {
            if original.is_empty() || original.len() > crate::socket::event::MAX_EVENT_BYTES {
                return Err(LedgerError::ContextMismatch);
            }
            evidence.extend((original.len() as u32).to_be_bytes());
            evidence.extend(original);
        }
        let blobs = self.signing_blobs(false)?;
        let (manifest, manifest_bytes) = blobs.encode(
            c.owner(proposer),
            crate::store::signing_blobs::Kind::FixedManifest,
            &body,
        )?;
        let (evidence, evidence_bytes) = blobs.encode(
            c.owner(proposer),
            crate::store::signing_blobs::Kind::FixedEvidence,
            &evidence,
        )?;
        let record = Journal::FixedAct(Record::Root {
            txid: txid.to_byte_array(),
            proposer,
            root: crate::store::fixed_capacity::Root {
                id: checked.id(),
                participants: checked
                    .manifest()
                    .groups
                    .iter()
                    .fold(0, |mask, group| mask | group.mask),
                manifest: manifest.clone(),
                evidence: evidence.clone(),
            },
        });
        self.reserve_journal_records(std::slice::from_ref(&record))?;
        if blobs
            .install_public_preparation(&manifest, &manifest_bytes)
            .and_then(|()| {
                #[cfg(any(test, feature = "test-support"))]
                crate::table::cut::Cut::FixedSessionManifestInstalled.reached();
                blobs.install_public_preparation(&evidence, &evidence_bytes)
            })
            .and_then(|()| {
                #[cfg(any(test, feature = "test-support"))]
                crate::table::cut::Cut::FixedSessionEvidenceInstalled.reached();
                self.append_journal_payload(&record.encode().ok_or(LedgerError::Capacity)?)
            })
            .is_err()
        {
            self.require_reopen();
            return Err(LedgerError::ReopenRequired);
        }
        #[cfg(any(test, feature = "test-support"))]
        crate::table::cut::Cut::FixedSessionRootSaved.reached();
        Ok(())
    }
    pub(crate) fn fixed_capacity(&self, txid: &Txid) -> Result<Option<Capacity>, LedgerError> {
        self.with_journal_index(|i| Ok(i.fixed_acts.capacity.get(&txid.to_byte_array()).cloned()))
    }

    /// Reserve all supported children from local table facts before F1. A
    /// persisted reservation with incomplete physical slots is retryable; it
    /// grants neither approval nor a nonce-use capability.
    pub(crate) fn fixed_prepare_signing_payment(
        &mut self,
        txid: Txid,
        profile: &Profile,
        baseline: [u8; 32],
        author: u8,
    ) -> Result<Capacity, LedgerError> {
        if self.fixed_work_closed(&txid)? {
            return Err(LedgerError::ProposalClosed);
        }
        profile.groups().map_err(|_| LedgerError::ContextMismatch)?;
        let members = u8::try_from(profile.owners.len()).map_err(|_| LedgerError::Capacity)?;
        if author >= members {
            return Err(LedgerError::ContextMismatch);
        }
        let payment = self.fixed_prepare_payment(
            txid,
            profile.wallet,
            profile.configuration,
            baseline,
            author,
        )?;
        if payment.completion.is_some() || payment.private_work_retired {
            return Err(LedgerError::ProposalClosed);
        }
        let (capacity, record) =
            self.fixed_capacity_reservation(txid, profile, baseline, author)?;
        if let Some(record) = record {
            self.reserve_journal_records(std::slice::from_ref(&record))?;
            self.append_journal_payload(&record.encode().ok_or(LedgerError::Capacity)?)?;
            #[cfg(any(test, feature = "test-support"))]
            crate::table::cut::Cut::FixedCapacityReserved.reached();
        }
        let blobs = self.signing_blobs(true)?;
        for proposer in 0..capacity.members {
            if !capacity.assigned.contains_key(&proposer) {
                blobs.ensure_unused_owned(
                    capacity.owner(proposer),
                    capacity.unfilled_kinds(proposer),
                )?;
                #[cfg(any(test, feature = "test-support"))]
                crate::table::cut::Cut::FixedCapacityChildAllocated.reached();
            }
        }
        Ok(capacity)
    }

    /// Exact capacity facts, not a completed reservation. A new capacity record
    /// must be durable before preparing any of its unassigned physical slots.
    pub(in crate::store) fn fixed_capacity_reservation(
        &self,
        txid: Txid,
        profile: &Profile,
        baseline: [u8; 32],
        author: u8,
    ) -> Result<(Capacity, Option<Journal>), LedgerError> {
        if self.fixed_work_closed(&txid)? {
            return Err(LedgerError::ProposalClosed);
        }
        profile.groups().map_err(|_| LedgerError::ContextMismatch)?;
        let members = u8::try_from(profile.owners.len()).map_err(|_| LedgerError::Capacity)?;
        if author >= members {
            return Err(LedgerError::ContextMismatch);
        }
        let payment = self
            .fixed_payment(&txid)?
            .ok_or(LedgerError::ContextMismatch)?;
        if payment.wallet != profile.wallet
            || payment.configuration != profile.configuration
            || payment.baseline != baseline
            || payment.seat != author
        {
            return Err(LedgerError::ContextMismatch);
        }
        if payment.completion.is_some() || payment.private_work_retired {
            return Err(LedgerError::ProposalClosed);
        }
        let capacity = match self.fixed_capacity(&txid)? {
            Some(c)
                if c.members == members
                    && c.author == author
                    && c.wallet == profile.wallet
                    && c.configuration == profile.configuration =>
            {
                (c, None)
            }
            Some(_) => return Err(LedgerError::ContextMismatch),
            None => {
                let c = Capacity {
                    wallet: profile.wallet,
                    configuration: profile.configuration,
                    txid: txid.to_byte_array(),
                    author,
                    members,
                    assigned: Default::default(),
                    roots: Default::default(),
                };
                let record = Journal::FixedAct(Record::Capacity {
                    txid: txid.to_byte_array(),
                    members,
                });
                self.preflight_local_resources(members, initial_charge(&c))?;
                (c, Some(record))
            }
        };
        Ok(capacity)
    }

    pub(super) fn fixed_work_blob_future(&self) -> Result<Charge, LedgerError> {
        let capacities = self.with_journal_index(|i| {
            Ok(i.fixed_acts
                .active
                .iter()
                .filter_map(|id| i.fixed_acts.capacity.get(id))
                .cloned()
                .collect::<Vec<_>>())
        })?;
        if capacities.is_empty() {
            return Ok(Charge::default());
        }
        let allocated = if crate::os::exists(&self.signing_path) {
            self.signing_blobs(false)?.measured_usage_by_execution()?
        } else {
            Default::default()
        };
        let mut future = Charge::default();
        for c in capacities {
            for seat in 0..c.members {
                if c.assigned.contains_key(&seat) {
                    continue;
                }
                let held = allocated.get(&c.owner(seat)).copied().unwrap_or_default();
                let bytes: u64 = c.kinds(seat).iter().map(|k| k.limit() as u64 + 4096).sum();
                future.blob_bytes += bytes.saturating_sub(held.0);
                future.blob_files += (c.kinds(seat).len() as u64).saturating_sub(held.1);
            }
        }
        Ok(future)
    }

    pub(super) fn fixed_work_sql_future(&self) -> Result<u64, LedgerError> {
        let capacities = self.with_journal_index(|i| {
            Ok(i.fixed_acts
                .active
                .iter()
                .filter_map(|id| i.fixed_acts.capacity.get(id))
                .cloned()
                .collect::<Vec<_>>())
        })?;
        let consumed =
            super::local_delivery_consumption::consumption_by_scope(&self.store.connection)?;
        let mut future = 0;
        for c in capacities {
            for proposer in 0..c.members {
                let used = consumed.get(&(c.owner(proposer), 1)).copied().unwrap_or(0);
                future += c
                    .output_sql(proposer)
                    .checked_sub(used)
                    .ok_or(LedgerError::ContextMismatch)?;
                {
                    // One authenticated root per proposer has protected room.
                    // Additional roots remain optional and cannot borrow it.
                    let retained:u64 = self.store.connection.query_row(
                        "SELECT COALESCE(MAX(reserved),0) FROM fixed_inbox_slots WHERE txid=?1 AND author=?2 AND kind=2",
                        rusqlite::params![c.txid.as_slice(),proposer],|r|r.get(0))?;
                    future += crate::store::fixed_capacity::ROOT_SQL
                        .checked_sub(retained)
                        .ok_or(LedgerError::ContextMismatch)?;
                }
            }
        }
        Ok(future)
    }

    pub(super) fn fixed_root_expected(&self, txid: &Txid, author: u8) -> Result<bool, LedgerError> {
        if self.fixed_work_closed(txid)? {
            return Ok(false);
        }
        let Some(c) = self.fixed_capacity(txid)? else {
            return Ok(false);
        };
        if author >= c.members {
            return Ok(false);
        }
        self.store.connection.query_row("SELECT NOT EXISTS(SELECT 1 FROM fixed_inbox_slots WHERE txid=?1 AND author=?2 AND kind=2)",
            rusqlite::params![c.txid.as_slice(),author],|r|r.get(0)).map_err(|_|LedgerError::Io)
    }
}

fn initial_charge(c: &Capacity) -> Charge {
    let members = c.members;
    let author = c.author;
    let blob_bytes = (0..members)
        .flat_map(|s| c.kinds(s))
        .map(|k| k.limit() as u64 + 4096)
        .sum();
    let blob_files = (0..members).map(|s| c.kinds(s).len() as u64).sum();
    let sql_bytes = (0..members)
        .map(|s| {
            c.output_sql(s)
                + crate::store::fixed_capacity::ROOT_SQL
                + if s == author {
                    u64::from(members - 1) * super::fixed_inputs::INPUT_BYTES
                } else {
                    u64::from(members - 2) * super::fixed_inputs::INPUT_BYTES
                }
        })
        .sum();

    Charge {
        journal_bytes: (c.reserved() + crate::store::fixed_capacity::FRAME) as u64,
        sql_bytes,
        blob_bytes,
        blob_files,
    }
}

impl Ledger {
    /// Read-only estimate using the same child capacity as the commit path.
    /// No tickets, files, approvals or nonce allocations are created here.
    pub(crate) fn tally_proposal_capacity(
        &self,
        txid: &Txid,
        profile: &Profile,
    ) -> Result<(), LedgerError> {
        self.check_durable()?;
        let members = u8::try_from(profile.owners.len()).map_err(|_| LedgerError::Capacity)?;
        profile.groups().map_err(|_| LedgerError::ContextMismatch)?;
        let mut charge = Charge::default();
        if self.fixed_capacity(txid)?.is_none() {
            let c = Capacity {
                wallet: profile.wallet,
                configuration: profile.configuration,
                txid: txid.to_byte_array(),
                author: profile.proposer,
                members,
                assigned: Default::default(),
                roots: Default::default(),
            };
            if !c.valid() {
                return Err(LedgerError::ContextMismatch);
            }
            if self.with_journal_index(|i| {
                Ok(
                    i.fixed_acts.active.len() >= crate::store::fixed_capacity::MAX_PAYMENTS
                        && !i.fixed_acts.active.contains(&txid.to_byte_array()),
                )
            })? {
                return Err(LedgerError::Capacity);
            }
            charge = initial_charge(&c);
        }
        if self.fixed_payment(txid)?.is_none() {
            use crate::store::signing_blobs::Kind;
            let kinds = [Kind::FixedCompletion, Kind::FixedCompletionPublication];
            charge = charge
                .checked_add(Charge {
                    journal_bytes: (crate::store::fixed_payments::BUDGET
                        + crate::store::fixed_capacity::FRAME)
                        as u64,
                    sql_bytes: super::admission::LOCAL_ACTION_SQL_RESERVE,
                    blob_bytes: kinds.iter().map(|k| k.limit() as u64 + 4096).sum(),
                    blob_files: kinds.len() as u64,
                })
                .ok_or(LedgerError::Capacity)?;
        }
        self.preflight_local_resources(members, charge)
    }
}

#[cfg(test)]
#[path = "fixed_capacity_budget_tests.rs"]
mod budget_tests;
