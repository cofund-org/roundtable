//! Explicit SQLite housekeeping, outside protected mutation orderings.
use super::*;

const CHECKPOINT_BYTES: u64 = 8 * 1024 * 1024;
const CHECK_AFTER_CHANGES: u64 = 128;

impl Ledger {
    /// Checkpoint a large WAL during a separate owner maintenance turn.
    ///
    /// The first call checks crash-left work. Later calls require 128 further
    /// row changes before inspecting the file, so SQLite's reusable WAL high
    /// water mark cannot trigger repeated checkpoints on read-only views.
    /// PASSIVE never waits for readers or truncates their file. The existing
    /// synchronous/full-fsync settings still apply. Returns whether a checkpoint
    /// call ran; a busy reader may leave frames for a later maintenance turn.
    ///
    /// This never runs inside F1, F2, F3, or F4 and does not change their barrier
    /// counter. Its independent checkpoint I/O is maintenance, not a commit of
    /// new application or authorization facts.
    pub fn maintain_wal(&mut self) -> Result<bool, LedgerError> {
        self.ensure_usable()?;
        if !self.store.connection.is_autocommit() {
            return Err(LedgerError::ContextMismatch);
        }
        let changes: u64 = self
            .store
            .connection
            .query_row("SELECT total_changes()", [], |row| row.get(0))?;
        if self
            .wal_checked_changes
            .is_some_and(|previous| changes.saturating_sub(previous) < CHECK_AFTER_CHANGES)
        {
            return Ok(false);
        }
        self.wal_checked_changes = Some(changes);
        let metadata = match crate::os::fs::symlink_metadata(&self.wal_path) {
            Ok(metadata) if metadata.is_file() => metadata,
            Ok(_) => return Err(LedgerError::Io),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(_) => return Err(LedgerError::Io),
        };
        if metadata.len() < CHECKPOINT_BYTES {
            return Ok(false);
        }
        if self.barriers.held() {
            // A signing cleanup is in progress; checkpoint on a later turn.
            self.wal_checked_changes = None;
            return Ok(false);
        }
        self.check_durable()?;
        let result = self
            .store
            .connection
            .query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            });
        match result {
            Ok((_, _, _)) => Ok(true),
            Err(rusqlite::Error::SqliteFailure(error, _))
                if matches!(
                    error.code,
                    rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
                ) =>
            {
                Ok(false)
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
    struct FixedEntropy;
    impl Entropy for FixedEntropy {
        fn fill(&mut self, bytes: &mut [u8]) -> Option<()> {
            bytes.fill(41);
            Some(())
        }
    }
    fn layout(label: &str) -> StoreLayout {
        let directory =
            std::env::temp_dir().join(format!("roundtable-wal-{label}-{}", std::process::id()));
        let _ = crate::os::fs::remove_dir_all(&directory);
        crate::os::fs::create_dir(&directory).unwrap();
        StoreLayout::beside(&directory, "table")
    }
    fn record(seed: u8) -> LatchRecord {
        LatchRecord {
            txid: Txid::from_byte_array([seed; 32]),
            outpoints: vec![OutPoint::null()],
            state: LatchState::Signing,
        }
    }
    fn header(record: &LatchRecord) -> Header {
        Header {
            txid: record.txid,
            memo: "physical storage fixture".into(),
            proposer_slot: 0,
            replaces: None,
        }
    }

    fn fill_wal(ledger: &mut Ledger) {
        let record = record(81);
        ledger.prepare_motion(&header(&record), b"fixture").unwrap();
        // Canonical motion rows are sufficient for this physical-storage test;
        // application tests separately validate real PSBTs before storage.
        ledger
            .transaction(|tx| {
                tx.execute(
                    "UPDATE motions SET psbt=zeroblob(10485760) WHERE txid=?1",
                    [record.txid.to_byte_array().as_slice()],
                )
                .map_err(|_| LedgerError::Io)?;
                Ok(())
            })
            .unwrap();
        assert!(crate::os::fs::metadata(&ledger.wal_path).unwrap().len() >= CHECKPOINT_BYTES);
    }

    #[test]
    fn a_large_wal_is_checkpointed_separately_and_idle_views_do_not_repeat_it() {
        let layout = layout("explicit-wal");
        let mut ledger = Ledger::open(&layout, &mut FixedEntropy).unwrap();
        fill_wal(&mut ledger);
        let before = crate::os::fs::metadata(&layout.database).unwrap().len();
        let barriers = ledger.barriers().count();
        assert!(ledger.maintain_wal().unwrap());
        assert!(crate::os::fs::metadata(&layout.database).unwrap().len() > before);
        assert_eq!(ledger.barriers().count(), barriers);
        assert_eq!(
            ledger
                .connection()
                .query_row("PRAGMA wal_autocheckpoint", [], |row| row.get::<_, u64>(0))
                .unwrap(),
            0
        );
        let high_water = crate::os::fs::metadata(&ledger.wal_path).unwrap().len();
        assert!(
            high_water >= CHECKPOINT_BYTES,
            "PASSIVE deliberately keeps the reusable file"
        );
        for _ in 0..100 {
            assert!(!ledger.maintain_wal().unwrap());
        }
        // Real future writes re-arm maintenance even if the physical file stays
        // at the same high-water mark; SQLite reuses the checkpointed frames.
        ledger
            .transaction(|tx| {
                for _ in 0..CHECK_AFTER_CHANGES {
                    tx.execute("UPDATE maintenance_meta SET generated=generated+1", [])
                        .map_err(|_| LedgerError::Io)?;
                }
                Ok(())
            })
            .unwrap();
        assert!(ledger.maintain_wal().unwrap());
        assert!(crate::os::fs::metadata(&ledger.wal_path).unwrap().len() <= high_water);
        drop(ledger);
        let reopened = Ledger::open(&layout, &mut FixedEntropy).unwrap();
        assert_eq!(
            reopened
                .connection()
                .query_row("SELECT generated FROM maintenance_meta", [], |row| row
                    .get::<_, u64>(0))
                .unwrap(),
            CHECK_AFTER_CHANGES
        );
    }

    #[test]
    fn checkpoint_never_runs_inside_an_application_transaction_or_small_wal() {
        let layout = layout("explicit-wal-transaction");
        let mut ledger = Ledger::open(&layout, &mut FixedEntropy).unwrap();
        assert!(!ledger.maintain_wal().unwrap());
        ledger.connection().execute_batch("BEGIN").unwrap();
        assert_eq!(ledger.maintain_wal(), Err(LedgerError::ContextMismatch));
        ledger.connection().execute_batch("ROLLBACK").unwrap();
        assert!(!ledger.maintain_wal().unwrap());
    }

    fn assert_refused(other: &rusqlite::Connection) {
        other.busy_timeout(std::time::Duration::ZERO).unwrap();
        assert!(matches!(
            other.query_row("SELECT COUNT(*) FROM motions", [], |row| row.get::<_, i64>(0)),
            Err(rusqlite::Error::SqliteFailure(error, _))
                if error.code == rusqlite::ErrorCode::DatabaseBusy
        ));
    }

    #[test]
    fn no_other_connection_reads_and_checkpoints_retry_only_after_new_writes() {
        let layout = layout("explicit-wal-reader");
        let mut ledger = Ledger::open(&layout, &mut FixedEntropy).unwrap();
        fill_wal(&mut ledger);
        // The store's connection holds the database exclusively: no reader can
        // pin WAL frames, so a passive checkpoint is never held back by one.
        let reader = rusqlite::Connection::open_with_flags(
            &layout.database,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        assert_refused(&reader);
        drop(reader);
        ledger
            .transaction(|tx| {
                tx.execute("UPDATE motions SET memo='new committed memo'", [])
                    .map_err(|_| LedgerError::Io)?;
                Ok(())
            })
            .unwrap();
        assert!(ledger.maintain_wal().unwrap());
        assert!(!ledger.maintain_wal().unwrap());
        ledger
            .transaction(|tx| {
                for _ in 0..CHECK_AFTER_CHANGES {
                    tx.execute("UPDATE maintenance_meta SET generated=generated+1", [])
                        .map_err(|_| LedgerError::Io)?;
                }
                Ok(())
            })
            .unwrap();
        assert!(ledger.maintain_wal().unwrap());
        drop(ledger);
        let ledger = Ledger::open(&layout, &mut FixedEntropy).unwrap();
        assert_eq!(
            ledger
                .connection()
                .query_row("SELECT memo FROM motions", [], |row| row
                    .get::<_, String>(0))
                .unwrap(),
            "new committed memo"
        );
    }

    #[test]
    fn physical_wal_pressure_pauses_optional_growth_until_the_owner_reopens() {
        let layout = layout("physical-pressure");
        let mut ledger = Ledger::open(&layout, &mut FixedEntropy).unwrap();
        ledger
            .connection()
            .execute_batch(
                "CREATE TABLE pressure_fixture(body BLOB NOT NULL) STRICT; \
             INSERT INTO pressure_fixture VALUES(zeroblob(1048576));",
            )
            .unwrap();
        // Keep logical contents near 1 MiB while more than 256 MiB of committed
        // WAL frames accumulate between maintenance turns.
        for n in 0..270 {
            ledger
                .connection()
                .execute(
                    "UPDATE pressure_fixture SET body=?1",
                    [vec![(n % 251 + 1) as u8; 1_048_576]],
                )
                .unwrap();
        }
        let last = vec![(269 % 251 + 1) as u8; 1_048_576];
        assert!(crate::os::fs::metadata(&ledger.wal_path).unwrap().len() > 256 * 1024 * 1024);
        assert!(
            ledger
                .measured_resource_usage(2)
                .unwrap()
                .measured_sql_bytes
                < 2 * 1024 * 1024
        );
        let sequence = ledger.log_length().unwrap();
        assert_eq!(ledger.preflight_optional_sql(1), Err(LedgerError::Capacity));
        assert!(ledger.maintain_wal().unwrap());
        assert!(!ledger.maintain_wal().unwrap());
        assert_eq!(ledger.log_length().unwrap(), sequence);
        // Closing the final owner safely releases the reusable high-water
        // allocation.
        drop(ledger);
        let ledger = Ledger::open(&layout, &mut FixedEntropy).unwrap();
        ledger.preflight_optional_sql(1).unwrap();
        let current: Vec<u8> = ledger
            .connection()
            .query_row("SELECT body FROM pressure_fixture", [], |r| r.get(0))
            .unwrap();
        assert_eq!(current, last);
        assert_eq!(ledger.log_length().unwrap(), sequence);
        drop(ledger);
        crate::os::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
    }
}
