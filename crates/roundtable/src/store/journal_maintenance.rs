//! Protected journal maintenance, serialized under the existing store lease.
use super::*;
use crate::store::{
    journal_checkpoint as checkpoint, journal_state,
};

const TAIL_TRIGGER: usize = 16 * 1024 * 1024;
const PRESSURE_TRIGGER: usize = 48 * 1024 * 1024;
/// S17: settled payments' journal bytes return at the next rotation. Charges
/// already returned at settlement; this bounds how long the bytes linger.
const SETTLED_TRIGGER: usize = 64;

impl Ledger {
    fn checkpoint_sql(
        &self,
        meta: checkpoint::GenerationMeta,
        sequence: u64,
    ) -> Result<(), LedgerError> {
        // The owner is deliberately poisoned during generation promotion.
        // This maintenance-only transaction cannot use the public mutation
        // guard, and must not make the owner usable before selector sync.
        sqlite::validate_pragmas(&self.store.connection).map_err(|_| LedgerError::Io)?;
        let tx = self
            .store
            .connection
            .unchecked_transaction()?;
        tx.execute("INSERT INTO journal_checkpoint_meta(id,generation,base_sequence,snapshot_root,predecessor_head)
                VALUES(1,?1,?2,?3,?4) ON CONFLICT(id) DO UPDATE SET generation=excluded.generation,
                base_sequence=excluded.base_sequence,snapshot_root=excluded.snapshot_root,predecessor_head=excluded.predecessor_head",
                rusqlite::params![i64::try_from(meta.generation).map_err(|_|LedgerError::Capacity)?,i64::try_from(meta.base_sequence).map_err(|_|LedgerError::Capacity)?,meta.snapshot_root.as_slice(),meta.predecessor_head.as_slice()])?;
        self.record_log_length(&tx, sequence)?;
        tx.commit().map_err(|_| LedgerError::Io)
    }

    pub(super) fn finish_checkpoint_open(&mut self) -> Result<(), LedgerError> {
        let Some(meta) = self.store.checkpoint_meta else {
            return Ok(());
        };
        if !self.store.selector_needs_publish && !self.store.checkpoint_sql_needs_repair {
            return Ok(());
        }
        let sequence = self.log_length()?;
        self.validate_checkpoint_objects(true)?;
        self.checkpoint_sql(meta, sequence)?;
        if self.store.selector_needs_publish {
            let previous = checkpoint::read_ready(&self.layout, &self.store.install)
                .map_err(|_| LedgerError::ContextMismatch)?;
            checkpoint::publish_selector(&self.layout, &self.store.install, meta, previous)
                .map_err(|_| LedgerError::Io)?;
        }
        self.store.selector_needs_publish = false;
        self.store.checkpoint_sql_needs_repair = false;
        Ok(())
    }

    /// Checkpoint redundant protected history in a separate owner turn.
    /// Live signing promises and exact command/nonce facts remain retained.
    ///
    /// # Errors
    /// Returns a storage/context refusal without discarding the selected
    /// generation. Ambiguous selection failures require reopening the owner.
    pub fn maintain_journal(&mut self) -> Result<bool, LedgerError> {
        let sequence = self.log_length()?;
        if self.journal_checked_sequence == Some(sequence) {
            return Ok(false);
        }
        self.journal_checked_sequence = Some(sequence);
        self.rotate_journal(false)
    }

    #[cfg(any(test, feature = "test-support"))]
    /// Force a protected-state checkpoint in qualification fixtures.
    ///
    /// # Errors
    /// Returns the same durability, capacity and context refusals as maintenance.
    pub fn checkpoint_journal_for_test(&mut self) -> Result<bool, LedgerError> {
        self.rotate_journal(true)
    }

    fn validate_checkpoint_objects(&self, allow_public_repair: bool) -> Result<(), LedgerError> {
        self.validate_signing_blobs()?;
        let refs = self.with_journal_index(|i| {
            let additional = i.tally_supply.references().collect::<Vec<_>>();
            Ok(i.fixed_acts
                .live_refs()
                .into_iter()
                .chain(i.frost_formation.stages.values())
                .chain(additional)
                .cloned()
                .collect::<Vec<_>>())
        })?;
        if refs.is_empty() {
            return Ok(());
        }
        let blobs = self.signing_blobs(false)?;
        for reference in refs {
            let result = blobs.read(&reference);
            // A missing public final witness/original cannot grant private
            // authority. Preserve its protected completion fence and permit
            // opening for verified repair; all private/approval evidence stays
            // mandatory. New checkpoints still require every referenced object.
            if allow_public_repair
                && reference.kind == crate::store::signing_blobs::Kind::TallyCheckpoint
            {
                continue;
            }
            if allow_public_repair
                && matches!(
                    reference.kind,
                    crate::store::signing_blobs::Kind::FixedCompletion
                        | crate::store::signing_blobs::Kind::FixedCompletionPublication
                )
            {
                continue;
            }
            result?;
        }
        Ok(())
    }

    pub(super) fn finish_checkpoint_cleanup(&mut self) -> Result<(), LedgerError> {
        if let Some(candidate) = self.store.unselected_candidate {
            let (sequence, head, snapshot) = self.with_journal_index(|current| {
                Ok((current.next_sequence - 1, current.head, journal_state::encode(current)?))
            })?;
            let previous = self
                .store
                .checkpoint_meta
                .map(checkpoint::Ready::Checkpoint)
                .unwrap_or(checkpoint::Ready::InitialLog);
            checkpoint::discard_unprepared_partial_candidate(
                &self.layout,
                &self.store.install,
                previous,
                candidate,
                sequence,
                head,
                &snapshot,
            )
            .map_err(|_| LedgerError::ContextMismatch)?;
            self.store.unselected_candidate = None;
        }
        if let Some(meta) = self.store.checkpoint_meta {
            checkpoint::retire_selected_predecessor(&self.layout, &self.store.install, meta)
                .map_err(|_| LedgerError::ContextMismatch)?;
        }
        Ok(())
    }

    fn rotate_journal(&mut self, force: bool) -> Result<bool, LedgerError> {
        self.check_durable()?;
        if !self.store.connection.is_autocommit() {
            return Err(LedgerError::ContextMismatch);
        }
        let old = self.with_journal_index(|i| Ok(i.clone()))?;
        let reserved = old
            .pending_completion_bytes
            .checked_add(old.fixed_acts.reserved)
            .and_then(|n| n.checked_add(old.signing_delivery.reserved))
            .and_then(|n| n.checked_add(old.admission.reserved))
            .and_then(|n| n.checked_add(old.tally_notice_reserved()))
            .ok_or(LedgerError::Capacity)?;
        if !force
            && old.clean_length < TAIL_TRIGGER
            && old.journal_bytes().saturating_add(reserved) < PRESSURE_TRIGGER
            && old.settled_in_tail < SETTLED_TRIGGER
        {
            return Ok(false);
        }
        if old.torn_tail {
            return Err(LedgerError::ReopenRequired);
        }
        self.replay_proposal_journal()?;
        self.validate_checkpoint_objects(false)?;
        let bytes = journal_state::encode(&old)?;
        let decoded = journal_state::decode(&bytes)?;
        if journal_state::encode(&decoded)? != bytes {
            return Err(LedgerError::ContextMismatch);
        }
        // Header overhead is reserved conservatively; generation module checks
        // the exact file sizes independently before publication.
        if bytes
            .len()
            .checked_add(512)
            .and_then(|n| n.checked_add(reserved))
            .is_none_or(|n| n > self.log_capacity)
        {
            return Err(LedgerError::Capacity);
        }
        if !force && bytes.len().saturating_add(1024 * 1024) >= old.journal_bytes() {
            return Ok(false);
        }
        self.require_disk_space(
            crate::store::resource_budget::Charge::default(),
            u64::try_from(bytes.len())
                .ok()
                .and_then(|n| n.checked_add(512))
                .ok_or(LedgerError::Capacity)?,
        )?;
        let previous = self
            .store
            .checkpoint_meta
            .map(checkpoint::Ready::Checkpoint)
            .unwrap_or(checkpoint::Ready::InitialLog);
        let generation = self.store.checkpoint_meta.map_or(Ok(1), |m| {
            m.generation.checked_add(1).ok_or(LedgerError::Capacity)
        })?;
        let sequence = old
            .next_sequence
            .checked_sub(1)
            .ok_or(LedgerError::ContextMismatch)?;
        // A crash before SQL preparation may leave only a strict prefix of the
        // candidate files. They carry no append authority and can be retried.
        let candidate = checkpoint::checkpoint_path(&self.layout, generation);
        if crate::os::exists(&candidate)
            || crate::os::exists(checkpoint::tail_path(&self.layout, generation))
        {
            checkpoint::discard_unprepared_partial_candidate(
                &self.layout,
                &self.store.install,
                previous,
                generation,
                sequence,
                old.head,
                &bytes,
            )
            .map_err(|_| LedgerError::ContextMismatch)?;
        }
        self.poisoned.set(true);
        let result = (|| {
            let meta = checkpoint::prepare_generation(
                &self.layout,
                &self.store.install,
                generation,
                sequence,
                old.head,
                &bytes,
            )
            .map_err(|_| LedgerError::Io)?;
            #[cfg(any(test, feature = "test-support"))]
            Cut::CheckpointFiles.reached();
            self.checkpoint_sql(meta, sequence)?;
            #[cfg(any(test, feature = "test-support"))]
            Cut::CheckpointSql.reached();
            checkpoint::publish_selector(&self.layout, &self.store.install, meta, previous)
                .map_err(|_| LedgerError::Io)?;
            #[cfg(any(test, feature = "test-support"))]
            Cut::CheckpointSelector.reached();
            // Switch internally while still poisoned; no caller can append.
            self.log_path = checkpoint::tail_path(&self.layout, generation);
            self.store.active_log_path = self.log_path.clone();
            self.store.base_sequence = sequence;
            self.store.checkpoint_meta = Some(meta);
            self.store.checkpoint_bytes = Some(bytes.clone());
            let rebuilt = crate::store::proposal_journal::JournalIndex::read_checkpoint(
                &self.layout,
                &self.store.install,
                meta,
            )?;
            if journal_state::encode(&rebuilt)? != bytes {
                return Err(LedgerError::ContextMismatch);
            }
            *self.journal_index.borrow_mut() = Some(rebuilt);
            // All dependent objects were validated before the switch. The
            // selected bytes/root/tail have now passed independent cold parsing.
            checkpoint::retire_previous(&self.layout, &self.store.install, previous, meta)
                .map_err(|_| LedgerError::Io)?;
            #[cfg(any(test, feature = "test-support"))]
            Cut::CheckpointRetired.reached();
            Ok(())
        })();
        match result {
            Ok(()) => {
                self.poisoned.set(false);
                Ok(true)
            }
            Err(_) => {
                self.require_reopen();
                Err(LedgerError::ReopenRequired)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Fixed;
    impl Entropy for Fixed {
        fn fill(&mut self, b: &mut [u8]) -> Option<()> {
            b.fill(17);
            Some(())
        }
    }
    fn layout(name: &str) -> StoreLayout {
        let dir = std::env::temp_dir().join(format!(
            "roundtable-journal-maint-{name}-{}",
            std::process::id()
        ));
        let _ = crate::os::fs::remove_dir_all(&dir);
        crate::os::fs::create_dir(&dir).unwrap();
        StoreLayout::beside(&dir, "member")
    }
    #[test]
    fn checkpoint_keeps_pending_signing_and_accepts_stale_sql() {
        let layout = layout("rollback");
        let mut ledger = Ledger::open(&layout, &mut Fixed).unwrap();
        let record = LatchRecord {
            txid: Txid::from_byte_array([81; 32]),
            outpoints: vec![bitcoin::OutPoint::null()],
            state: LatchState::Signing,
        };
        ledger.f1_latch_signing(&record).unwrap();
        let pending = ledger
            .with_journal_index(|i| Ok(i.pending_completion_bytes))
            .unwrap();
        assert!(pending > 0);
        assert!(ledger.checkpoint_journal_for_test().unwrap());
        let sequence = ledger.log_length().unwrap();
        ledger
            .connection()
            .execute("DELETE FROM journal_checkpoint_meta", [])
            .unwrap();
        ledger
            .connection()
            .execute("UPDATE latch_meta SET last_log_seq=0", [])
            .unwrap();
        drop(ledger);
        let ledger = Ledger::open(&layout, &mut Fixed).unwrap();
        assert_eq!(ledger.log_length().unwrap(), sequence);
        assert_eq!(
            ledger
                .with_journal_index(|i| Ok(i.pending_completion_bytes))
                .unwrap(),
            pending
        );
        assert!(ledger.has_signing_intent(&record.txid));
    }
    #[test]
    fn multiple_rotations_keep_global_sequence_and_one_live_generation() {
        let layout = layout("rotations");
        let mut ledger = Ledger::open(&layout, &mut Fixed).unwrap();
        for n in 1..5u8 {
            let record = LatchRecord {
                txid: Txid::from_byte_array([n; 32]),
                outpoints: vec![bitcoin::OutPoint::null()],
                state: LatchState::Signing,
            };
            ledger.f1_latch_signing(&record).unwrap();
            assert_eq!(ledger.log_length().unwrap(), u64::from(n));
            ledger.checkpoint_journal_for_test().unwrap();
            assert_eq!(ledger.log_length().unwrap(), u64::from(n));
        }
        drop(ledger);
        let ledger = Ledger::open(&layout, &mut Fixed).unwrap();
        assert_eq!(ledger.log_length().unwrap(), 4);
        assert_eq!(
            ledger
                .with_journal_index(|i| Ok(i.authorizations.len()))
                .unwrap(),
            4
        );
    }

    #[test]
    fn lifetime_receipts_and_controls_cross_old_counts_without_losing_exact_history() {
        use crate::store::proposals::PreparationAssociation;

        fn identity(value: u32) -> [u8; 32] {
            let mut id = [71; 32];
            id[..4].copy_from_slice(&value.to_be_bytes());
            id
        }

        let layout = layout("lifetime-receipts");
        let mut ledger = Ledger::open(&layout, &mut Fixed).unwrap();
        let draft = bitcoin::Psbt::from_unsigned_tx(bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn::default()],
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(1_000),
                script_pubkey: bitcoin::ScriptBuf::new(),
            }],
        })
        .unwrap();
        let txid = draft.unsigned_tx.compute_txid();
        ledger
            .prepare_motion(
                &Header {
                    txid,
                    memo: String::new(),
                    proposer_slot: 0,
                    replaces: None,
                },
                &draft.serialize(),
            )
            .unwrap();

        // Exercise the production durable writer and blob store, not only an
        // in-memory reducer. These are small storage-layer control payloads;
        // protocol decoding/signing is qualified separately.
        for n in 1..=4_097u32 {
            let slot = identity(10_000 + (n - 1) % 1_025);
            let request = identity(20_000 + n);
            ledger.frost_formation_save(slot, 0, 1, &slot).unwrap();
            ledger
                .associate_preparation(PreparationAssociation {
                    intent_id: identity(n),
                    request_digest: request,
                    txid: txid.to_byte_array(),
                    incarnation: 1,
                })
                .unwrap();
            if n % 1_024 == 0 {
                assert!(ledger.checkpoint_journal_for_test().unwrap());
            }
        }
        assert!(ledger.checkpoint_journal_for_test().unwrap());
        let sequence = ledger.log_length().unwrap();
        let expected = ledger.with_journal_index(journal_state::encode).unwrap();
        assert!(expected.len() < super::super::log::MAX_LOG_BYTES);
        assert_eq!(
            ledger.with_journal_index(|index| Ok(index.lifecycle.snapshot().preparations.len())).unwrap(),
            4_097
        );
        assert_eq!(
            ledger
                .with_journal_index(|i| Ok(i.frost_formation.stages.len()))
                .unwrap(),
            1_025
        );

        // Roll the SQL materialization back across all five checkpoints.
        ledger
            .connection()
            .execute_batch(
                "DELETE FROM journal_checkpoint_meta; \
             UPDATE latch_meta SET last_log_seq=0;",
            )
            .unwrap();
        drop(ledger);
        let mut ledger = Ledger::open(&layout, &mut Fixed).unwrap();
        assert_eq!(ledger.log_length().unwrap(), sequence);
        assert_eq!(
            ledger.with_journal_index(journal_state::encode).unwrap(),
            expected
        );
        for n in [1, 1_024, 1_025, 4_096, 4_097] {
            let association = ledger
                .preparation_association(&identity(n))
                .unwrap()
                .unwrap();
            assert_eq!(association.request_digest, identity(20_000 + n));
            let mut conflicting = association;
            conflicting.request_digest = [93; 32];
            assert_eq!(
                ledger.associate_preparation(conflicting),
                Err(LedgerError::ContextMismatch)
            );
        }
        assert_eq!(
            ledger.frost_formation_save(identity(10_000), 0, 1, b"changed stage"),
            Err(LedgerError::ContextMismatch)
        );
        assert_eq!(ledger.log_length().unwrap(), sequence);
        assert_eq!(
            ledger.with_journal_index(journal_state::encode).unwrap(),
            expected
        );
        drop(ledger);
        crate::os::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
    }

    #[test]
    fn notice_identity_and_ack_survive_checkpoint_then_tail_database_rollback() {
        use crate::store::proposals::{ClosureCause, LifecycleJournal as L};
        let layout = layout("notices");
        let mut ledger = Ledger::open(&layout, &mut Fixed).unwrap();
        let a = Txid::from_byte_array([31; 32]);
        let b = Txid::from_byte_array([32; 32]);
        for txid in [a, b] {
            ledger
                .prepare_motion(
                    &Header {
                        txid,
                        memo: String::new(),
                        proposer_slot: 0,
                        replaces: None,
                    },
                    b"fixture",
                )
                .unwrap();
            ledger
                .connection()
                .execute(
                    "UPDATE proposal_state SET locally_live=1 WHERE txid=?1",
                    [txid.to_byte_array().as_slice()],
                )
                .unwrap();
        }
        ledger
            .commit_lifecycle_records(&[L::Closure {
                txid: a.to_byte_array(),
                cause: ClosureCause::Declines,
            }])
            .unwrap();
        ledger
            .commit_lifecycle_records(&[L::NoticeAcknowledged { high_water: 1 }])
            .unwrap();
        let unrecorded = [90u8; 32];
        ledger.connection().execute(
            "INSERT INTO proposal_notices(sequence,txid,cause) VALUES(900,?1,0)",
            [unrecorded.as_slice()],
        ).unwrap();
        ledger.checkpoint_journal_for_test().unwrap();
        let protected = ledger.with_journal_index(|i| Ok(i.lifecycle.snapshot())).unwrap();
        assert_eq!(protected.notice_allocator_floor, 1);
        assert!(!protected.notices.contains_key(&900));
        ledger.connection().execute("DELETE FROM proposal_notices WHERE sequence=900", []).unwrap();
        let base = ledger.log_length().unwrap();
        ledger
            .commit_lifecycle_records(&[L::Closure {
                txid: b.to_byte_array(),
                cause: ClosureCause::Declines,
            }])
            .unwrap();
        // A second terminal cause never issues another notice for the same txid.
        ledger
            .commit_lifecycle_records(&[L::Closure {
                txid: a.to_byte_array(),
                cause: ClosureCause::Declines,
            }])
            .unwrap();
        ledger
            .connection()
            .execute(
                "DELETE FROM proposal_notices WHERE txid=?1",
                [b.to_byte_array().as_slice()],
            )
            .unwrap();
        ledger
            .connection()
            .execute(
                "UPDATE proposal_state SET closed_declines=0,locally_live=0 WHERE txid=?1",
                [b.to_byte_array().as_slice()],
            )
            .unwrap();
        ledger
            .connection()
            .execute("UPDATE latch_meta SET last_log_seq=?1", [base])
            .unwrap();
        drop(ledger);
        let ledger = Ledger::open(&layout, &mut Fixed).unwrap();
        let pending:Vec<Vec<u8>>=ledger.connection().prepare("SELECT txid FROM proposal_notices WHERE sequence>(SELECT notices_ack FROM proposal_policy) ORDER BY sequence").unwrap()
            .query_map([],|r|r.get(0)).unwrap().map(Result::unwrap).collect();
        assert_eq!(pending, vec![b.to_byte_array().to_vec()]);
        let second_sequence: u64 = ledger.connection().query_row(
            "SELECT sequence FROM proposal_notices WHERE txid=?1",
            [b.to_byte_array().as_slice()], |row| row.get(0),
        ).unwrap();
        assert_eq!(second_sequence, 2);
        let count: i64 = ledger
            .connection()
            .query_row("SELECT count(*) FROM proposal_notices", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 2);
    }
}
