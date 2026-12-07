//! Owned native journal effect. Preparation consumes the live append lane;
//! writing and installing its completion are separate operations. Dropped or
//! uncertain effects leave the original Ledger unusable until explicit reopen.
//! The compatibility wrapper drives the same boundaries synchronously.
use super::*;
use crate::store::proposal_journal::Record;
use std::io::{Seek, SeekFrom, Write};

/// Exact prepared bytes, original journal position and native writer lease.
/// No clone/serialization or public constructor; one value permits one write.
#[must_use = "retain the prepared journal append through completion or reopen"]
pub(crate) struct Append {
    owner: Arc<Barriers>,
    _lease: Arc<crate::store::lease::Lease>,
    path: PathBuf,
    sequence: u64,
    previous_head: [u8; 32],
    clean_length: usize,
    torn_tail: bool,
    entry: Vec<u8>,
    decoded: Record,
    preceding_files: Option<PrecedingFiles>,
    recovery_files: Option<super::fixed_approval_recovery::Files>,
    // Drop last, after the native lease and payload. Loss of this witness must
    // not appear complete before this effect has released its lease reference.
    _pending: Arc<()>,
}

struct PrecedingFiles {
    blobs: crate::store::signing_blobs::Blobs,
    payment_slots: Option<[u8; 32]>,
    public_approval: bool,
    objects: Vec<(crate::store::blob_format::BlobRef, Vec<u8>)>,
}

#[must_use = "deliver the exact durable journal receipt to its original owner"]
pub(crate) struct Receipt {
    append: Append,
    length: u64,
    modified: Option<crate::clock::SystemTime>,
}

impl Append {
    /// The exact immutable original must be installed before its journal
    /// reference is appended. Both writes retain this opening's original lease.
    pub(in crate::store) fn with_checkpoint_blob(
        mut self,
        blobs: crate::store::signing_blobs::Blobs,
        reference: crate::store::blob_format::BlobRef,
        bytes: Vec<u8>,
    ) -> Self {
        self.preceding_files = Some(PrecedingFiles {
            blobs,
            payment_slots: None,
            public_approval: false,
            objects: vec![(reference, bytes)],
        });
        self
    }

    pub(in crate::store) fn with_nonce_domain_blob(
        mut self,
        blobs: crate::store::signing_blobs::Blobs,
        reference: crate::store::blob_format::BlobRef,
        bytes: Vec<u8>,
    ) -> Self {
        self.preceding_files = Some(PrecedingFiles {
            blobs,
            payment_slots: None,
            public_approval: false,
            objects: vec![(reference, bytes)],
        });
        self
    }

    /// The immutable proposer template precedes its exact journal frame. A
    /// first approval keeps consent and Prepared together in that same frame.
    pub(in crate::store) fn with_proposer_blob(
        mut self,
        blobs: crate::store::signing_blobs::Blobs,
        bytes: Vec<u8>,
    ) -> Result<Self, LedgerError> {
        if self.preceding_files.is_some() {
            return Err(LedgerError::ContextMismatch);
        }
        let reference = super::fixed_proposal_store::proposer_reference(&self.decoded)?.clone();
        self.preceding_files = Some(PrecedingFiles {
            blobs,
            payment_slots: None,
            public_approval: false,
            objects: vec![(reference, bytes)],
        });
        Ok(self)
    }

    pub(in crate::store) fn with_proposer_publication_blob(
        mut self,
        blobs: crate::store::signing_blobs::Blobs,
        bytes: Vec<u8>,
    ) -> Result<Self, LedgerError> {
        let Record::FixedAct(crate::store::fixed_acts::Record::Proposer(
            crate::store::fixed_proposals::Record::Publication { originals, .. },
        )) = &self.decoded
        else {
            return Err(LedgerError::ContextMismatch);
        };
        if self.preceding_files.is_some()
            || originals.kind != crate::store::blob_format::Kind::FixedProposerOriginals
        {
            return Err(LedgerError::ContextMismatch);
        }
        self.preceding_files = Some(PrecedingFiles {
            blobs,
            payment_slots: None,
            public_approval: false,
            objects: vec![(originals.clone(), bytes)],
        });
        Ok(self)
    }

    /// Payment completion slots must exist before the reservation is recorded.
    pub(in crate::store) fn with_payment_slots(
        mut self,
        blobs: crate::store::signing_blobs::Blobs,
    ) -> Result<Self, LedgerError> {
        let Record::FixedAct(crate::store::fixed_acts::Record::Payment(
            crate::store::fixed_payments::Record::Reserved {
                wallet,
                configuration,
                txid,
                ..
            },
        )) = &self.decoded
        else {
            return Err(LedgerError::ContextMismatch);
        };
        if self.preceding_files.is_some() {
            return Err(LedgerError::ContextMismatch);
        }
        let owner = crate::store::fixed_payments::owner(*wallet, *configuration, *txid);
        self.preceding_files = Some(PrecedingFiles {
            blobs,
            payment_slots: Some(owner),
            public_approval: false,
            objects: vec![],
        });
        Ok(self)
    }

    /// Both public objects are installed before the exact Prepared reference.
    /// References come from the admitted record, never from caller metadata.
    pub(in crate::store) fn with_fixed_preparation_blobs(
        mut self,
        blobs: crate::store::signing_blobs::Blobs,
        manifest_bytes: Vec<u8>,
        evidence_bytes: Vec<u8>,
    ) -> Result<Self, LedgerError> {
        let Record::FixedAct(crate::store::fixed_acts::Record::Prepared {
            manifest, evidence, ..
        }) = &self.decoded
        else {
            return Err(LedgerError::ContextMismatch);
        };
        if self.preceding_files.is_some() {
            return Err(LedgerError::ContextMismatch);
        }
        self.preceding_files = Some(PrecedingFiles {
            blobs,
            payment_slots: None,
            public_approval: false,
            objects: vec![
                (manifest.clone(), manifest_bytes),
                (evidence.clone(), evidence_bytes),
            ],
        });
        Ok(self)
    }

    pub(in crate::store) fn with_dependency_blob(
        mut self,
        blobs: crate::store::signing_blobs::Blobs,
        bytes: Vec<u8>,
    ) -> Result<Self, LedgerError> {
        let Record::FixedAct(crate::store::fixed_acts::Record::Dependencies { bundle, .. }) =
            &self.decoded
        else {
            return Err(LedgerError::ContextMismatch);
        };
        if self.preceding_files.is_some() {
            return Err(LedgerError::ContextMismatch);
        }
        self.preceding_files = Some(PrecedingFiles {
            blobs,
            payment_slots: None,
            public_approval: false,
            objects: vec![(bundle.clone(), bytes)],
        });
        Ok(self)
    }

    /// The admitted Signed record owns this unreferenced public approval slot.
    /// No secret or Checked context crosses the journal worker.
    pub(in crate::store) fn with_fixed_approval_blob(
        mut self,
        blobs: crate::store::signing_blobs::Blobs,
        bytes: Vec<u8>,
    ) -> Result<Self, LedgerError> {
        let Record::FixedAct(crate::store::fixed_acts::Record::Signed { result, .. }) =
            &self.decoded
        else {
            return Err(LedgerError::ContextMismatch);
        };
        if self.preceding_files.is_some()
            || result.kind != crate::store::blob_format::Kind::FixedApproval
        {
            return Err(LedgerError::ContextMismatch);
        }
        self.preceding_files = Some(PrecedingFiles {
            blobs,
            payment_slots: None,
            public_approval: true,
            objects: vec![(result.clone(), bytes)],
        });
        Ok(self)
    }

    pub(super) fn with_approval_recovery(
        mut self,
        files: super::fixed_approval_recovery::Files,
    ) -> Result<Self, LedgerError> {
        if self.preceding_files.is_some()
            || self.recovery_files.is_some()
            || !files.matches(&self.decoded)
        {
            return Err(LedgerError::ContextMismatch);
        }
        self.recovery_files = Some(files);
        Ok(self)
    }
    /// Native storage worker only. The original lease survives even if its
    /// Ledger/caller closes while this write is pending. An error is not a
    /// reusable append capability, including an uncertain fsync result.
    pub(crate) fn write(self) -> Result<Receipt, LedgerError> {
        if self.recovery_files.is_some() && self.preceding_files.is_some() {
            return Err(LedgerError::ContextMismatch);
        }
        if let Some(files) = &self.recovery_files {
            files.install().map_err(|_| LedgerError::ReopenRequired)?;
        }
        if let Some(preceding) = &self.preceding_files {
            if let Some(owner) = preceding.payment_slots {
                use crate::store::signing_blobs::Kind;
                preceding
                    .blobs
                    .reserve_owned(
                        owner,
                        &[Kind::FixedCompletion, Kind::FixedCompletionPublication],
                    )
                    .map_err(|_| LedgerError::ReopenRequired)?;
            }
            for (reference, bytes) in &preceding.objects {
                if preceding.public_approval {
                    // The complete saved vector remains in the journal. Only
                    // this still-unreferenced public slot can be reconstructed.
                    preceding
                        .blobs
                        .reset_unreferenced_owned(reference.execution, &[reference.kind])
                        .map_err(|_| LedgerError::ReopenRequired)?;
                }
                if reference.kind == crate::store::blob_format::Kind::FixedProposerOriginals {
                    preceding.blobs.install_proposer_originals(reference, bytes)
                } else {
                    preceding.blobs.install(reference, bytes)
                }
                .map_err(|_| LedgerError::ReopenRequired)?;
                #[cfg(any(test, feature = "test-support"))]
                match reference.kind {
                    crate::store::blob_format::Kind::FixedProposerOriginals => {
                        crate::table::cut::Cut::FixedProposerOriginalsStored.reached()
                    }
                    crate::store::blob_format::Kind::FixedProposerPlan => {
                        crate::table::cut::Cut::FixedProposerPlanStored.reached()
                    }
                    crate::store::blob_format::Kind::TallyCheckpoint => {
                        crate::table::cut::Cut::TallyCheckpointStored.reached()
                    }
                    crate::store::blob_format::Kind::NonceDomain => {
                        crate::table::cut::Cut::TallyNonceDomainStored.reached()
                    }
                    _ => {}
                }
            }
        }
        // Distinguish actual persistence from the later receipt-adoption wait.
        // Opt-in diagnostics contain only a closed record class and durations.
        #[cfg(debug_assertions)]
        let trace = std::env::var_os("MDK_TALLY_TRACE").is_some().then(|| {
            let kind = match &self.decoded {
                Record::TallyPrivate(crate::store::tally_private::Record::Entering { .. }) => {
                    "enter"
                }
                Record::TallyPrivate(crate::store::tally_private::Record::Saved { .. }) => "save",
                _ => "other",
            };
            (kind, crate::clock::Instant::now())
        });
        #[cfg(debug_assertions)]
        let mut sync_us = None;
        #[allow(unused_mut)]
        let mut write = || -> std::io::Result<_> {
            let clean = u64::try_from(self.clean_length)
                .map_err(|_| std::io::Error::other("journal offset is invalid"))?;
            let mut file = crate::os::fs::OpenOptions::new()
                .write(true)
                .open(&self.path)?;
            // Keep the existing repair-before-extension durability boundary.
            if self.torn_tail {
                file.set_len(clean)?;
                file.sync_data()?;
            }
            file.seek(SeekFrom::Start(clean))?;
            file.write_all(&self.entry)?;
            #[cfg(debug_assertions)]
            let sync_started = trace.map(|_| crate::clock::Instant::now());
            let synced = file.sync_data();
            #[cfg(debug_assertions)]
            if let Some(started) = sync_started {
                sync_us = Some(started.elapsed().as_micros());
            }
            synced?;
            let metadata = file.metadata()?;
            if clean.checked_add(self.entry.len() as u64) != Some(metadata.len()) {
                return Err(std::io::Error::other(
                    "journal length changed during append",
                ));
            }
            Ok((metadata.len(), metadata.modified().ok()))
        };
        let written = write();
        #[cfg(debug_assertions)]
        if let Some((kind, started)) = trace {
            eprintln!(
                "Tally journal timing: kind={kind} write_us={} sync_us={sync_us:?} ok={}",
                started.elapsed().as_micros(),
                written.is_ok()
            );
        }
        let (length, modified) = written.map_err(|_| LedgerError::ReopenRequired)?;
        #[cfg(any(test, feature = "test-support"))]
        match &self.decoded {
            Record::FixedAct(crate::store::fixed_acts::Record::Proposer(
                crate::store::fixed_proposals::Record::Publication { .. },
            )) => crate::table::cut::Cut::FixedProposerOriginalsRecorded.reached(),
            Record::FixedAct(crate::store::fixed_acts::Record::Proposer(
                crate::store::fixed_proposals::Record::Released { .. },
            )) => crate::table::cut::Cut::FixedProposerReleaseRecorded.reached(),
            _ => {}
        }

        #[cfg(any(test, feature = "test-support"))]
        if matches!(
            self.decoded,
            Record::FixedAct(crate::store::fixed_acts::Record::Proposer(
                crate::store::fixed_proposals::Record::Produced { .. }
            ))
        ) {
            crate::table::cut::Cut::FixedProposerRecorded.reached();
        }

        #[cfg(any(test, feature = "test-support"))]
        if super::fixed_proposal_store::proposer_reference(&self.decoded).is_ok() {
            crate::table::cut::Cut::FixedProposerPlanRecorded.reached();
        }
        #[cfg(any(test, feature = "test-support"))]
        if matches!(self.decoded, Record::NonceDomain(_)) {
            crate::table::cut::Cut::TallyNonceDomainRecorded.reached();
        }
        #[cfg(any(test, feature = "test-support"))]
        if self
            .preceding_files
            .as_ref()
            .is_some_and(|files| files.public_approval)
        {
            crate::table::cut::Cut::FixedAfterApprovalSaved.reached();
        }
        Ok(Receipt {
            append: self,
            length,
            modified,
        })
    }
}

impl Receipt {
    pub(in crate::store) fn is_fixed_approval(
        &self,
        act: [u8; 32],
        result: &crate::store::blob_format::BlobRef,
    ) -> bool {
        self.append.decoded
            == Record::FixedAct(crate::store::fixed_acts::Record::Signed {
                act,
                result: result.clone(),
            })
    }
    pub(in crate::store) fn is_preparation_record(&self, expected: &Record) -> bool {
        self.append.decoded == *expected
    }
    pub(super) fn is_tally_supply(&self, record: &crate::store::tally_supply::Record) -> bool {
        self.append.decoded == Record::TallySupply(record.clone())
    }
    pub(super) fn is_nonce_window(&self, record: &crate::store::nonce_windows::Record) -> bool {
        self.append.decoded == Record::NonceWindow(record.clone())
    }

    pub(super) fn is_nonce_evidence(
        &self,
        write: &roundtable_core::runtime::nonce_evidence::Write,
    ) -> bool {
        self.append.decoded == super::nonce_evidence::journal(write)
    }

    pub(super) fn is_nonce_domain(&self, record: &crate::store::nonce_domain::Record) -> bool {
        self.append.decoded == Record::NonceDomain(record.clone())
    }
    pub(super) fn is_tally_private(&self, record: &crate::store::tally_private::Record) -> bool {
        self.append.decoded == Record::TallyPrivate(record.clone())
    }
}

impl Ledger {
    pub(in crate::store) fn prepare_journal_append(
        &mut self,
        payload: &[u8],
    ) -> Result<Append, LedgerError> {
        // An append moves the journal head, which a signing cleanup's
        // protection read must not see change between its steps.
        if self.barriers.held() {
            return Err(LedgerError::Pending);
        }
        let (sequence, previous_head, clean_length, torn_tail) =
            self.with_journal_index(|index| {
                Ok((
                    index.next_sequence,
                    index.head,
                    index.clean_length,
                    index.torn_tail,
                ))
            })?;
        let decoded = Record::decode(payload).ok_or(LedgerError::ContextMismatch)?;
        let entry = log::encode(&self.store.install, sequence, &previous_head, payload)
            .map_err(LedgerError::Log)?;
        let mut projected =
            self.with_journal_index(|index| Ok(index.preview(std::slice::from_ref(&decoded))))?;
        projected
            .absorb(decoded.clone())
            .ok_or(LedgerError::ContextMismatch)?;
        if clean_length
            .checked_add(projected.checkpoint_size)
            .and_then(|n| n.checked_add(entry.len()))
            .and_then(|n| n.checked_add(projected.pending_completion_bytes))
            .and_then(|n| n.checked_add(projected.fixed_acts.reserved))
            .and_then(|n| n.checked_add(projected.signing_delivery.reserved))
            .and_then(|n| n.checked_add(projected.admission.reserved))
            .and_then(|n| n.checked_add(projected.tally_notice_reserved()))
            .is_none_or(|size| size > self.log_capacity)
        {
            return Err(LedgerError::Capacity);
        }
        // A pending writer exclusively owns this journal position. Cached
        // reads, another append, or maintenance may not cross the boundary.
        self.journal_pending = true;
        let pending = Arc::new(());
        self.journal_pending_owner = Arc::downgrade(&pending);
        Ok(Append {
            _pending: pending,
            owner: self.barriers.clone(),
            _lease: self.store.lease.clone(),
            path: self.log_path.clone(),
            sequence,
            previous_head,
            clean_length,
            torn_tail,
            entry,
            decoded,
            preceding_files: None,
            recovery_files: None,
        })
    }

    pub(in crate::store) fn complete_journal_append(
        &mut self,
        receipt: Receipt,
    ) -> Result<(), LedgerError> {
        let Receipt {
            append,
            length,
            modified,
        } = receipt;
        if !Arc::ptr_eq(&append.owner, &self.barriers) {
            return Err(LedgerError::ContextMismatch);
        }
        if !self.journal_pending || self.poisoned.get() {
            return Err(LedgerError::ReopenRequired);
        }
        let mut cached = self.journal_index.borrow_mut();
        let index = cached.as_mut().ok_or(LedgerError::ReopenRequired)?;
        if index.next_sequence != append.sequence
            || index.head != append.previous_head
            || index.clean_length != append.clean_length
            || index.torn_tail != append.torn_tail
        {
            return Err(LedgerError::ReopenRequired);
        }
        if let Some(record) = append.decoded.authorization() {
            self.store
                .connection
                .execute(
                    "INSERT OR IGNORE INTO temp.journal_authorizations(txid) VALUES(?1)",
                    [record.txid.to_byte_array().as_slice()],
                )
                .map_err(|_| LedgerError::ReopenRequired)?;
            self.approved_headers.insert(record.txid);
        }
        // Entering/Saved change only the existing act's private component
        // state and reserved byte count. They cannot change payment membership,
        // exact approval, or the SQL proposal projection. Preparation already
        // established that projection; receipt adoption need not rebuild it.
        let refresh_projection = match &append.decoded {
            Record::TallyPrivate(
                crate::store::tally_private::Record::Entering { .. }
                | crate::store::tally_private::Record::Saved { .. },
            ) => false,
            _ => true,
        };
        index
            .absorb(append.decoded)
            .ok_or(LedgerError::ReopenRequired)?;
        if refresh_projection {
            self.refresh_fixed_projection(index)?;
        }
        index.stamp = (length, modified);
        index.head = append.entry[append.entry.len() - 32..]
            .try_into()
            .map_err(|_| LedgerError::ReopenRequired)?;
        index.next_sequence = append
            .sequence
            .checked_add(1)
            .ok_or(LedgerError::ReopenRequired)?;
        index.clean_length = usize::try_from(length).map_err(|_| LedgerError::ReopenRequired)?;
        index.torn_tail = false;
        self.barriers.charge();
        self.journal_pending = false;
        Ok(())
    }
}
