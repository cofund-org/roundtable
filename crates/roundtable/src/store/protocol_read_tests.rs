use super::*;

struct FixedEntropy;
impl Entropy for FixedEntropy {
    fn fill(&mut self, bytes: &mut [u8]) -> Option<()> {
        bytes.fill(63);
        Some(())
    }
}
fn fixture(label: &str) -> (StoreLayout, Ledger, Txid) {
    let dir = std::env::temp_dir().join(format!(
        "roundtable-protocol-read-{label}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let layout = StoreLayout::beside(&dir, "table");
    let ledger = Ledger::open(&layout, &mut FixedEntropy).unwrap();
    let txid = Txid::from_byte_array([88; 32]);
    ledger
        .store
        .connection
        .execute(
            "INSERT INTO proposal_state(txid,sequence) VALUES(?1,1)",
            [txid.to_byte_array().as_slice()],
        )
        .unwrap();
    (layout, ledger, txid)
}

#[test]
fn protocol_read_is_owned_and_unchanged_reads_remain_current() {
    let (_, ledger, txid) = fixture("owned");
    let read = ledger.signing_read(&txid).unwrap();
    let barriers = ledger.barriers.count();
    // Owned facts can cross an adapter completion channel. They do not keep
    // or access the SQLite connection on that worker.
    let read = std::thread::spawn(move || read).join().unwrap();
    assert!(
        !read
            .current(&ledger)
            .unwrap()
            .lifecycle
            .as_ref()
            .unwrap()
            .local_declined
    );
    ledger.signing_read(&txid).unwrap();
    ledger.proposal_lifecycle(&txid).unwrap();
    assert!(read.current(&ledger).is_ok());
    assert_eq!(ledger.barriers.count(), barriers);
}

#[test]
fn protocol_read_unchanged_chain_projection_preserves_revision() {
    let (_, mut ledger, txid) = fixture("chain-projection");
    for flags in [
        (false, false, false),
        (true, true, false),
        (false, false, true),
    ] {
        ledger
            .set_proposal_chain_state(&txid, flags.0, flags.1, flags.2)
            .unwrap();
        let read = ledger.signing_read(&txid).unwrap();
        let barriers = ledger.barriers.count();
        ledger
            .set_proposal_chain_state(&txid, flags.0, flags.1, flags.2)
            .unwrap();
        ledger
            .set_proposal_chain_suppressed(&txid, flags.0)
            .unwrap();
        assert!(
            read.current(&ledger).is_ok(),
            "unchanged chain facts invalidated an original read"
        );
        assert_eq!(ledger.barriers.count(), barriers);
        ledger
            .set_proposal_chain_suppressed(&txid, !flags.0)
            .unwrap();
        assert_eq!(read.current(&ledger), Err(LedgerError::StaleProposal));
        let changed = ledger.signing_read(&txid).unwrap();
        ledger
            .set_proposal_chain_state(&txid, flags.0, flags.1, flags.2)
            .unwrap();
        assert_eq!(changed.current(&ledger), Err(LedgerError::StaleProposal));
    }
    // A no-op still checks the original store's usability.
    ledger.require_reopen();
    assert_eq!(
        ledger.set_proposal_chain_state(&txid, false, false, true),
        Err(LedgerError::ReopenRequired)
    );
    assert_eq!(
        ledger.set_proposal_chain_suppressed(&txid, false),
        Err(LedgerError::ReopenRequired)
    );
}

#[test]
fn protocol_read_rejects_sql_only_lifecycle_changes_and_rollback() {
    let (_, ledger, txid) = fixture("sql");
    let read = ledger.signing_read(&txid).unwrap();
    let barriers = ledger.barriers.count();
    ledger
        .store
        .connection
        .execute(
            "UPDATE proposal_state SET local_declined=1 WHERE txid=?1",
            [txid.to_byte_array().as_slice()],
        )
        .unwrap();
    assert_eq!(
        ledger.barriers.count(),
        barriers,
        "a barrier-only revision misses this change"
    );
    assert_eq!(read.current(&ledger), Err(LedgerError::StaleProposal));
    let read = ledger.signing_read(&txid).unwrap();
    assert!(
        read.current(&ledger)
            .unwrap()
            .lifecycle
            .as_ref()
            .unwrap()
            .local_declined
    );
    ledger
        .store
        .connection
        .execute_batch("BEGIN; UPDATE proposal_state SET local_declined=0; ROLLBACK")
        .unwrap();
    assert!(
        ledger
            .proposal_lifecycle(&txid)
            .unwrap()
            .unwrap()
            .local_declined
    );
    // Conservative invalidation: a rolled-back mutation never revives an
    // earlier receipt, even where the visible rows again compare equal.
    assert_eq!(read.current(&ledger), Err(LedgerError::StaleProposal));
}

#[test]
fn protocol_read_rejects_pending_journal_writes_and_completed_appends() {
    let (_, mut ledger, txid) = fixture("journal");
    let read = ledger.signing_read(&txid).unwrap();
    let record = LatchRecord {
        txid,
        outpoints: vec![OutPoint {
            txid: Txid::from_byte_array([89; 32]),
            vout: 0,
        }],
        state: LatchState::Signing,
    };
    let append = ledger.prepare_journal_append(&record.encode()).unwrap();
    assert_eq!(read.current(&ledger), Err(LedgerError::Pending));
    assert!(matches!(
        ledger.signing_read(&txid),
        Err(LedgerError::Pending)
    ));
    let receipt = std::thread::spawn(move || append.write())
        .join()
        .unwrap()
        .unwrap();
    assert_eq!(read.current(&ledger), Err(LedgerError::Pending));
    ledger.complete_journal_append(receipt).unwrap();
    assert_eq!(read.current(&ledger), Err(LedgerError::StaleProposal));
    assert!(ledger.signing_read(&txid).unwrap().current(&ledger).is_ok());
}

#[test]
fn protocol_read_cannot_cross_reopen_or_another_owner() {
    let (layout, ledger, txid) = fixture("reopen");
    let read = ledger.signing_read(&txid).unwrap();
    let history = ledger.history_identity();
    drop(ledger);
    // A read does not prolong custody or the OS writer lease.
    let ledger = Ledger::open(&layout, &mut FixedEntropy).unwrap();
    assert_eq!(ledger.history_identity(), history);
    assert_eq!(read.current(&ledger), Err(LedgerError::StaleProposal));
    let (_, other, _) = fixture("other");
    assert_eq!(read.current(&other), Err(LedgerError::StaleProposal));
}

#[test]
fn protocol_read_refuses_open_transactions_and_intervening_changes() {
    let (_, ledger, txid) = fixture("intervening");
    let read = ledger.signing_read(&txid).unwrap();
    ledger.store.connection.execute_batch("BEGIN").unwrap();
    assert_eq!(read.current(&ledger), Err(LedgerError::StaleProposal));
    assert!(matches!(
        ledger.signing_read(&txid),
        Err(LedgerError::StaleProposal)
    ));
    ledger.store.connection.execute_batch("ROLLBACK").unwrap();
    assert!(matches!(
        ledger.protocol_read(|ledger| {
            let facts = ledger.proposal_lifecycle(&txid)?;
            ledger
                .store
                .connection
                .execute("UPDATE proposal_state SET local_stopped=1", [])
                .map_err(|_| LedgerError::Io)?;
            Ok(facts)
        }),
        Err(LedgerError::StaleProposal)
    ));
}

#[test]
fn protocol_read_refuses_after_owner_retirement() {
    let (_, ledger, txid) = fixture("retired");
    let read = ledger.signing_read(&txid).unwrap();
    ledger.require_reopen();
    assert_eq!(read.current(&ledger), Err(LedgerError::ReopenRequired));
}

#[test]
fn another_sqlite_connection_cannot_change_an_issued_protocol_read() {
    let (layout, ledger, txid) = fixture("external-sql");
    let read = ledger.signing_read(&txid).unwrap();
    let changes = read.revision.changes;
    // Fault injection: supported writers use the native lease. The store's
    // connection holds the database exclusively, so a connection bypassing
    // that lane is refused instead of changing rows under an issued read.
    let other = rusqlite::Connection::open(&layout.database).unwrap();
    other.busy_timeout(std::time::Duration::ZERO).unwrap();
    assert!(matches!(
        other.execute("UPDATE proposal_state SET local_stopped=1", []),
        Err(rusqlite::Error::SqliteFailure(error, _))
            if error.code == rusqlite::ErrorCode::DatabaseBusy
    ));
    assert_eq!(ledger.protocol_revision().unwrap().changes, changes);
    assert!(read.current(&ledger).is_ok());
}

#[test]
fn protocol_read_rejects_checkpoint_rotation() {
    let (_, mut ledger, txid) = fixture("checkpoint");
    let read = ledger.signing_read(&txid).unwrap();
    assert!(ledger.checkpoint_journal_for_test().unwrap());
    assert_eq!(read.current(&ledger), Err(LedgerError::StaleProposal));
    assert!(ledger.signing_read(&txid).unwrap().current(&ledger).is_ok());
}

#[test]
fn protocol_read_rejects_schema_changes_without_row_changes() {
    let (_, ledger, txid) = fixture("schema-only");
    let read = ledger.signing_read(&txid).unwrap();
    let changes = read.revision.changes;
    ledger
        .store
        .connection
        .execute_batch("CREATE TABLE revision_probe (v INTEGER)")
        .unwrap();
    assert_eq!(ledger.protocol_revision().unwrap().changes, changes);
    assert_eq!(read.current(&ledger), Err(LedgerError::StaleProposal));
    assert_eq!(
        read.before_append_completion(&ledger),
        Err(LedgerError::StaleProposal)
    );
}
