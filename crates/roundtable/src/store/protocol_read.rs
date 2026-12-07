//! Revision-bound owned protocol reads. Only this native adapter performs
//! journal/SQLite I/O. The values and policy predicates live in the shared core.
use super::*;
use roundtable_core::store::signing_read::SigningRead;
use roundtable_core::store::signing_read::{CheckpointRead, TallyPrivateRead};

#[derive(Debug, Eq, PartialEq)]
struct Revision {
    sequence: u64,
    head: [u8; 32],
    stamp: (u64, Option<crate::clock::SystemTime>),
    checkpoint: Option<crate::store::journal_checkpoint::GenerationMeta>,
    changes: u64,
    data_version: u64,
    schema_version: u64,
    barriers: u64,
}

/// An opening-local read receipt, not a durable revision or signing permit.
/// No Clone/serialization or external constructor. Keeping it does not hold
/// the OS writer lease; reopening the same history always invalidates it.
pub(crate) struct Read<T> {
    owner: Arc<Barriers>,
    revision: Revision,
    facts: T,
}

impl<T> Read<T> {
    pub(super) fn sequence(&self) -> u64 {
        self.revision.sequence
    }
    /// The admitted append owns the journal lane, so ordinary reads are blocked.
    /// Validate the unchanged SQL side BEFORE receipt adoption refreshes its
    /// projection; only that exact append may then advance the pinned revision.
    #[track_caller]
    pub(super) fn before_append_completion(&self, ledger: &Ledger) -> Result<(), LedgerError> {
        let connection = &ledger.store.connection;
        let changes = connection
            .query_row("SELECT total_changes()", [], |r| r.get::<_, u64>(0))?;
        let data_version = connection
            .query_row("PRAGMA main.data_version", [], |r| r.get::<_, u64>(0))?;
        let schema_version = connection
            .query_row("PRAGMA main.schema_version", [], |r| r.get::<_, u64>(0))?;
        if !Arc::ptr_eq(&self.owner, &ledger.barriers)
            || !connection.is_autocommit()
            || self.revision.changes != changes
            || self.revision.data_version != data_version
            || self.revision.schema_version != schema_version
            || self.revision.checkpoint != ledger.store.checkpoint_meta
            || self.revision.barriers != ledger.barriers.count()
        {
            #[cfg(debug_assertions)]
            if std::env::var_os("MDK_TALLY_TRACE").is_some() {
                let site = std::panic::Location::caller();
                eprintln!("Tally read refused: stage=before_append site={}:{} owner={} transaction={} changes={} data_version={} schema_version={} checkpoint={} barriers={}",
                    site.file().rsplit('/').next().unwrap_or("unknown"), site.line(),
                    !Arc::ptr_eq(&self.owner, &ledger.barriers), !connection.is_autocommit(),
                    self.revision.changes != changes, self.revision.data_version != data_version,
                    self.revision.schema_version != schema_version, self.revision.checkpoint != ledger.store.checkpoint_meta,
                    self.revision.barriers != ledger.barriers.count());
            }
            return Err(LedgerError::StaleProposal);
        }
        Ok(())
    }

    /// Consume only in the serialized original-owner turn immediately before
    /// applying its candidate. No await may separate validation and mutation.
    #[track_caller]
    pub(super) fn into_current(self, ledger: &Ledger) -> Result<T, LedgerError> {
        self.current(ledger)?;
        Ok(self.facts)
    }
    /// Return facts only after validation against their original current owner.
    /// The lifetime also borrows the Ledger. Consume these facts immediately
    /// in the serialized owner turn: interior mutations, clocks and live
    /// authority are not frozen by this borrow. Revalidate after any yield.
    #[track_caller]
    pub(crate) fn current<'a>(&'a self, ledger: &'a Ledger) -> Result<&'a T, LedgerError> {
        if !Arc::ptr_eq(&self.owner, &ledger.barriers) {
            #[cfg(debug_assertions)]
            if std::env::var_os("MDK_TALLY_TRACE").is_some() {
                let site = std::panic::Location::caller();
                eprintln!(
                    "Tally read refused: stage=current site={}:{} owner=true",
                    site.file().rsplit('/').next().unwrap_or("unknown"),
                    site.line()
                );
            }
            return Err(LedgerError::StaleProposal);
        }
        let current = ledger.protocol_revision()?;
        if self.revision != current {
            #[cfg(debug_assertions)]
            if std::env::var_os("MDK_TALLY_TRACE").is_some() {
                let site = std::panic::Location::caller();
                eprintln!("Tally read refused: stage=current site={}:{} sequence={} head={} stamp={} checkpoint={} changes={} data_version={} schema_version={} barriers={} history={:02x?} original_barriers={} current_barriers={}",
                    site.file().rsplit('/').next().unwrap_or("unknown"), site.line(),
                    self.revision.sequence != current.sequence, self.revision.head != current.head,
                    self.revision.stamp != current.stamp, self.revision.checkpoint != current.checkpoint,
                    self.revision.changes != current.changes, self.revision.data_version != current.data_version,
                    self.revision.schema_version != current.schema_version, self.revision.barriers != current.barriers,
                    ledger.history_identity(), self.revision.barriers, current.barriers);
            }
            return Err(LedgerError::StaleProposal);
        }
        Ok(&self.facts)
    }
}

impl Ledger {
    fn protocol_revision(&self) -> Result<Revision, LedgerError> {
        self.ensure_usable()?;
        // A read inside an uncommitted transaction must never escape as a
        // current read. The writer lane serializes all supported mutations.
        if !self.store.connection.is_autocommit() {
            return Err(LedgerError::StaleProposal);
        }
        // Refresh the index BEFORE sampling SQL: rebuilding its projections
        // can itself advance total_changes(). A durability counter alone
        // misses SQL-only projection changes and is insufficient here.
        let (sequence, head, stamp) =
            self.with_journal_index(|i| Ok((i.next_sequence, i.head, i.stamp)))?;
        let changes = self
            .store
            .connection
            .query_row("SELECT total_changes()", [], |row| row.get(0))?;
        let data_version = self
            .store
            .connection
            .query_row("PRAGMA main.data_version", [], |row| row.get(0))?;
        let schema_version = self
            .store
            .connection
            .query_row("PRAGMA main.schema_version", [], |row| row.get(0))?;
        Ok(Revision {
            sequence,
            head,
            stamp,
            checkpoint: self.store.checkpoint_meta,
            changes,
            data_version,
            schema_version,
            barriers: self.barriers.count(),
        })
    }

    /// Native storage-adapter turn. The closure returns owned bounded logical
    /// facts, never a store borrow. Any intervening projection mutation refuses
    /// the whole read; there is no implicit retry with a renewed deadline.
    pub(super) fn protocol_read<T>(
        &self,
        read: impl FnOnce(&Ledger) -> Result<T, LedgerError>,
    ) -> Result<Read<T>, LedgerError> {
        let revision = self.protocol_revision()?;
        let facts = read(self)?;
        let result = Read {
            owner: self.barriers.clone(),
            revision,
            facts,
        };
        result.current(self)?;
        Ok(result)
    }

    pub(crate) fn signing_read(&self, txid: &Txid) -> Result<Read<SigningRead>, LedgerError> {
        self.protocol_read(|ledger| ledger.signing_facts(txid))
    }

    fn signing_facts(&self, txid: &Txid) -> Result<SigningRead, LedgerError> {
        Ok(SigningRead {
            txid: *txid,
            work_closed: self.fixed_work_closed(txid)?,
            authorization: self.exact_authorization(txid)?,
            lifecycle: self.proposal_lifecycle(txid)?,
            payment_complete: self
                .fixed_payment(txid)?
                .is_some_and(|p| p.completion.is_some()),
        })
    }

    fn checkpoint_facts(
        &self,
        scope: crate::store::tally_checkpoints::Scope,
    ) -> Result<CheckpointRead, LedgerError> {
        Ok(CheckpointRead {
            history: self.history_identity(),
            scope,
            held: self.tally_checkpoint_hold(scope.1)?,
            slot: self.tally_checkpoint_slot(scope)?,
        })
    }

    pub(crate) fn checkpoint_read(
        &self,
        scope: crate::store::tally_checkpoints::Scope,
    ) -> Result<Read<CheckpointRead>, LedgerError> {
        self.protocol_read(|ledger| ledger.checkpoint_facts(scope))
    }

    pub(crate) fn tally_private_read(
        &self,
        id: [u8; 32],
    ) -> Result<Read<TallyPrivateRead>, LedgerError> {
        self.protocol_read(|ledger| {
            let act = ledger.fixed_act(id)?;
            let state = act.tally.as_ref().ok_or(LedgerError::ContextMismatch)?;
            let checkpoint = ledger.checkpoint_facts((state.policy, state.owner))?;
            let signing = ledger.signing_facts(&Txid::from_byte_array(act.txid))?;
            let current_policy = ledger
                .tally_policy()?
                .map(|policy| policy.id().map_err(|_| LedgerError::ContextMismatch))
                .transpose()?;
            let resources_live = ledger.with_journal_index(|index| {
                Ok(
                    roundtable_core::store::signing_read::tally_private_resources_live(
                        &act,
                        &index.tally_supply,
                        &index.nonce_windows,
                    ),
                )
            })?;
            Ok(TallyPrivateRead {
                act,
                signing,
                checkpoint,
                current_policy,
                resources_live,
            })
        })
    }
}

#[cfg(test)]
#[path = "protocol_read_tests.rs"]
mod tests;
