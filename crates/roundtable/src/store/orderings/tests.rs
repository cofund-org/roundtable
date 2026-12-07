use super::*;

struct FixedEntropy;
impl Entropy for FixedEntropy {
    fn fill(&mut self, bytes: &mut [u8]) -> Option<()> {
        bytes.fill(41);
        Some(())
    }
}

fn layout(label: &str) -> StoreLayout {
    let directory = std::env::temp_dir().join(format!(
        "roundtable-ordering-refactor-{label}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    StoreLayout::beside(&directory, "table")
}

fn record(seed: u8) -> LatchRecord {
    LatchRecord {
        txid: Txid::from_byte_array([seed; 32]),
        outpoints: vec![OutPoint {
            txid: Txid::from_byte_array([seed.wrapping_add(1); 32]),
            vout: 0,
        }],
        state: LatchState::Signing,
    }
}
fn header(record: &LatchRecord) -> Header {
    Header {
        txid: record.txid,
        memo: "capacity regression".into(),
        proposer_slot: 0,
        replaces: None,
    }
}
fn frame_length(record: &LatchRecord) -> usize {
    log::encode(&[41; 32], 1, &[0; 32], &record.fixture_payload())
        .unwrap()
        .len()
}

#[test]
fn owned_journal_append_keeps_the_os_lease_through_worker_and_receipt() {
    use std::sync::mpsc;
    use std::time::Duration;
    let layout = layout("owned-append-lease");
    let mut ledger = Ledger::open(&layout, &mut FixedEntropy).unwrap();
    let first = record(211);
    let before = std::fs::read(&layout.log).unwrap();
    let append = ledger.prepare_journal_append(&first.fixture_payload()).unwrap();
    assert_eq!(std::fs::read(&layout.log).unwrap(), before);
    assert_eq!(ledger.ensure_usable(), Err(LedgerError::Pending));
    assert_eq!(
        ledger.f1_latch_signing(&record(212)),
        Err(LedgerError::Pending)
    );
    let (release, wait) = mpsc::sync_channel(1);
    let (completed, delivered) = mpsc::sync_channel(1);
    let worker = std::thread::spawn(move || {
        wait.recv().unwrap();
        completed.send(append.write().unwrap()).ok().unwrap();
    });
    drop(ledger);
    assert!(matches!(
        Ledger::open(&layout, &mut FixedEntropy),
        Err(OpenRefusal::AlreadyLeased)
    ));
    release.send(()).unwrap();
    let receipt = delivered.recv_timeout(Duration::from_secs(2)).unwrap();
    worker.join().unwrap();
    assert!(matches!(
        Ledger::open(&layout, &mut FixedEntropy),
        Err(OpenRefusal::AlreadyLeased)
    ));
    drop(receipt);
    let ledger = Ledger::open(&layout, &mut FixedEntropy).unwrap();
    assert_eq!(
        ledger
            .latch()
            .unwrap()
            .holder(&first.outpoints[0])
            .map(|held| held.txid),
        Some(first.txid)
    );
}

#[test]
fn owned_journal_receipt_is_required_for_adoption_and_cannot_cross_owners() {
    let layout_a = layout("owned-append-a");
    let layout_b = layout("owned-append-b");
    let mut a = Ledger::open(&layout_a, &mut FixedEntropy).unwrap();
    let mut b = Ledger::open(&layout_b, &mut FixedEntropy).unwrap();
    let first = record(213);
    let count = a.barriers.count();
    let append = a.prepare_journal_append(&first.fixture_payload()).unwrap();
    let receipt = std::thread::spawn(move || append.write())
        .join()
        .unwrap()
        .unwrap();
    assert!(
        a.latch().is_err(),
        "unconsumed receipt must not expose a new live projection"
    );
    a.complete_journal_append(receipt).unwrap();
    assert_eq!(a.barriers.count(), count + 1);
    assert_eq!(
        a.latch()
            .unwrap()
            .holder(&first.outpoints[0])
            .map(|held| held.txid),
        Some(first.txid)
    );

    let second = record(214);
    let receipt = a
        .prepare_journal_append(&second.fixture_payload())
        .unwrap()
        .write()
        .unwrap();
    // FixedEntropy gives these stores equal persistent install bytes. Only
    // the exact native owner can consume its receipt.
    assert_eq!(
        b.complete_journal_append(receipt),
        Err(LedgerError::ContextMismatch)
    );
    assert!(b.ensure_usable().is_ok());
    assert!(b.latch().unwrap().holder(&second.outpoints[0]).is_none());
    assert_eq!(a.ensure_usable(), Err(LedgerError::ReopenRequired));
    drop(a);
    let a = Ledger::open(&layout_a, &mut FixedEntropy).unwrap();
    assert_eq!(
        a.latch()
            .unwrap()
            .holder(&second.outpoints[0])
            .map(|held| held.txid),
        Some(second.txid)
    );
}

#[test]
fn late_journal_receipt_cannot_clear_an_independent_store_retirement() {
    let layout = layout("owned-append-retired");
    let mut ledger = Ledger::open(&layout, &mut FixedEntropy).unwrap();
    let first = record(216);
    let append = ledger.prepare_journal_append(&first.fixture_payload()).unwrap();
    ledger.require_reopen();
    let receipt = append.write().unwrap();
    assert_eq!(
        ledger.complete_journal_append(receipt),
        Err(LedgerError::ReopenRequired)
    );
    assert_eq!(ledger.ensure_usable(), Err(LedgerError::ReopenRequired));
    drop(ledger);
    // The late write still reached durability. It resolves storage duty, not
    // the retired owner's authority to resume work or publish a live view.
    let ledger = Ledger::open(&layout, &mut FixedEntropy).unwrap();
    assert_eq!(
        ledger
            .latch()
            .unwrap()
            .holder(&first.outpoints[0])
            .map(|held| held.txid),
        Some(first.txid)
    );
}

#[test]
fn abandoned_or_failed_journal_effect_requires_explicit_reopen() {
    let layout = layout("owned-append-abandoned");
    let mut ledger = Ledger::open(&layout, &mut FixedEntropy).unwrap();
    let first = record(215);
    let before = std::fs::read(&layout.log).unwrap();
    drop(ledger.prepare_journal_append(&first.fixture_payload()).unwrap());
    assert_eq!(ledger.ensure_usable(), Err(LedgerError::ReopenRequired));
    assert_eq!(std::fs::read(&layout.log).unwrap(), before);
    drop(ledger);
    let mut ledger = Ledger::open(&layout, &mut FixedEntropy).unwrap();
    let append = ledger.prepare_journal_append(&first.fixture_payload()).unwrap();
    let backup = layout.log.with_extension("withheld");
    std::fs::rename(&layout.log, &backup).unwrap();
    assert!(matches!(append.write(), Err(LedgerError::ReopenRequired)));
    std::fs::rename(&backup, &layout.log).unwrap();
    assert_eq!(ledger.ensure_usable(), Err(LedgerError::ReopenRequired));
    drop(ledger);
    let mut ledger = Ledger::open(&layout, &mut FixedEntropy).unwrap();
    assert!(ledger
        .latch()
        .unwrap()
        .holder(&first.outpoints[0])
        .is_none());
    // Losing a completed receipt is different from not having written. Its
    // exact durable record is recovered, without replaying the effect.
    drop(
        ledger
            .prepare_journal_append(&first.fixture_payload())
            .unwrap()
            .write()
            .unwrap(),
    );
    assert_eq!(ledger.ensure_usable(), Err(LedgerError::ReopenRequired));
    drop(ledger);
    let ledger = Ledger::open(&layout, &mut FixedEntropy).unwrap();
    assert_eq!(
        ledger
            .latch()
            .unwrap()
            .holder(&first.outpoints[0])
            .map(|held| held.txid),
        Some(first.txid)
    );
}

#[test]
fn journal_worker_keeps_one_reserved_lane_and_exact_receipts_across_writes() {
    use std::time::{Duration, Instant};
    let layout = layout("reserved-journal-worker");
    let mut ledger = Ledger::open(&layout, &mut FixedEntropy).unwrap();
    let (mut lane, observed, release) = journal_worker::Reservation::gated();
    let original = lane.worker_id();
    for seed in [217, 219] {
        let record = record(seed);
        let append = ledger
            .prepare_journal_append(&record.fixture_payload())
            .unwrap();
        let mut task = lane.dispatch(append);
        observed.recv_timeout(Duration::from_secs(2)).unwrap();
        let start = Instant::now();
        for _ in 0..100 {
            assert!(task.poll().is_pending());
        }
        assert!(start.elapsed() < Duration::from_secs(1));
        assert_eq!(ledger.ensure_usable(), Err(LedgerError::Pending));
        release.send(()).unwrap();
        let until = Instant::now() + Duration::from_secs(2);
        let outcome = loop {
            match task.poll() {
                std::task::Poll::Ready(outcome) => break outcome.unwrap(),
                std::task::Poll::Pending => {
                    assert!(Instant::now() < until);
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        };
        assert_eq!(outcome.lane.worker_id(), original);
        ledger
            .complete_journal_append(outcome.receipt.unwrap())
            .unwrap();
        assert_eq!(
            ledger
                .latch()
                .unwrap()
                .holder(&record.outpoints[0])
                .map(|h| h.txid),
            Some(record.txid)
        );
        let committed = std::fs::read(&layout.log).unwrap();
        let revision = ledger.barriers.count();
        for _ in 0..3 {
            // The original receipt is linear. Repeated delivery polling cannot
            // manufacture another receipt, append or live durability advance.
            assert!(matches!(
                task.poll(),
                std::task::Poll::Ready(Err(LedgerError::ReopenRequired))
            ));
            assert!(ledger.ensure_usable().is_ok());
            assert_eq!(ledger.barriers.count(), revision);
            assert_eq!(std::fs::read(&layout.log).unwrap(), committed);
        }
        lane = outcome.lane;
    }
}

#[test]
fn lost_worker_receipt_requires_reopen_after_the_invoked_write_finishes() {
    use std::time::{Duration, Instant};
    let layout = layout("lost-journal-worker");
    let mut ledger = Ledger::open(&layout, &mut FixedEntropy).unwrap();
    let record = record(221);
    let (lane, observed, release) = journal_worker::Reservation::gated();
    let task = lane.dispatch(
        ledger
            .prepare_journal_append(&record.fixture_payload())
            .unwrap(),
    );
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    drop(task);
    assert_eq!(ledger.ensure_usable(), Err(LedgerError::Pending));
    release.send(()).unwrap();
    let until = Instant::now() + Duration::from_secs(2);
    while ledger.ensure_usable() == Err(LedgerError::Pending) {
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(ledger.ensure_usable(), Err(LedgerError::ReopenRequired));
    drop(ledger);
    let ledger = Ledger::open(&layout, &mut FixedEntropy).unwrap();
    assert_eq!(
        ledger
            .latch()
            .unwrap()
            .holder(&record.outpoints[0])
            .map(|h| h.txid),
        Some(record.txid)
    );
}

#[test]
fn f1_refuses_before_any_write_unless_the_complete_signing_pair_fits() {
    let layout = layout("pair-capacity");
    let mut ledger = Ledger::open(&layout, &mut FixedEntropy).unwrap();
    let first = record(1);
    let before = std::fs::read(&layout.log).unwrap();
    ledger.log_capacity = before.len() + frame_length(&first) * 2 - 1;
    assert_eq!(ledger.f1_latch_signing(&first), Err(LedgerError::Capacity));
    assert_eq!(std::fs::read(&layout.log).unwrap(), before);
    assert!(ledger
        .latch()
        .unwrap()
        .holder(&first.outpoints[0])
        .is_none());
    ledger.log_capacity += 1;
    ledger.f1_latch_signing(&first).unwrap();
    ledger
        .f2_commit_signed(&first, Some(&header(&first)), b"fixture psbt", 7, None)
        .unwrap();
    assert_eq!(
        std::fs::metadata(&layout.log).unwrap().len() as usize,
        ledger.log_capacity
    );
    let committed = std::fs::read(&layout.log).unwrap();
    // Exact recovery is idempotent even with no space for an additional frame.
    ledger.f1_latch_signing(&first).unwrap();
    ledger
        .f2_commit_signed(&first, None, b"fixture psbt", 7, None)
        .unwrap();
    assert_eq!(std::fs::read(&layout.log).unwrap(), committed);
    assert_eq!(
        ledger.f1_latch_signing(&record(3)),
        Err(LedgerError::Capacity)
    );
    drop(ledger);
    assert!(Ledger::open(&layout, &mut FixedEntropy).is_ok());
}

#[test]
fn an_unfinished_f1_reserves_its_f2_across_reopen_and_other_preparations() {
    let layout = layout("pending-capacity");
    let first = record(10);
    let second = record(20);
    let mut ledger = Ledger::open(&layout, &mut FixedEntropy).unwrap();
    let capacity =
        std::fs::metadata(&layout.log).unwrap().len() as usize + 3 * frame_length(&first);
    ledger.log_capacity = capacity;
    ledger.f1_latch_signing(&first).unwrap();
    drop(ledger);
    let mut ledger = Ledger::open(&layout, &mut FixedEntropy).unwrap();
    ledger.log_capacity = capacity;
    // Two frames appear free, but one already belongs to the first F2.
    assert_eq!(ledger.f1_latch_signing(&second), Err(LedgerError::Capacity));
    ledger.f1_latch_signing(&first).unwrap();
    ledger
        .f2_commit_signed(&first, Some(&header(&first)), b"fixture psbt", 7, None)
        .unwrap();
    assert!(log::parse(&std::fs::read(&layout.log).unwrap(), &ledger.store.install).is_ok());
}

#[test]
fn a_retried_authorization_requires_space_for_its_signed_receipt() {
    let layout = layout("retry-capacity");
    let first = record(30);
    let mut ledger = Ledger::open(&layout, &mut FixedEntropy).unwrap();
    ledger.f1_latch_signing(&first).unwrap();
    ledger.log_capacity = std::fs::metadata(&layout.log).unwrap().len() as usize;
    assert_eq!(ledger.f1_latch_signing(&first), Err(LedgerError::Capacity));
}

#[test]
fn an_uncertain_commit_poison_requires_reopen_instead_of_in_process_retry() {
    let layout = layout("commit-failure");
    let mut ledger = Ledger::open(&layout, &mut FixedEntropy).unwrap();
    ledger.store.connection.execute_batch("CREATE TEMP TABLE parent(id INTEGER PRIMARY KEY); CREATE TEMP TABLE child(parent INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED);").unwrap();
    // The statement succeeds; SQLite refuses COMMIT. The durable owner treats
    // every commit failure conservatively because an I/O failure there may
    // have committed despite the caller receiving an error.
    assert_eq!(
        ledger.transaction(|tx| {
            tx.execute("INSERT INTO child VALUES(1)", [])
                .map_err(|_| LedgerError::Io)?;
            Ok(())
        }),
        Err(LedgerError::ReopenRequired)
    );
    assert_eq!(
        ledger.f0_context(b"must not retry", "Test table"),
        Err(LedgerError::ReopenRequired)
    );
    assert_eq!(
        ledger.f1_latch_signing(&record(40)),
        Err(LedgerError::ReopenRequired)
    );
    drop(ledger);
    let mut reopened = Ledger::open(&layout, &mut FixedEntropy).unwrap();
    reopened
        .f0_context(b"recovered cleanly", "Test table")
        .unwrap();
}

#[test]
fn missing_cross_binding_row_rolls_back_f2_and_never_reports_success() {
    let layout = layout("missing-meta");
    let mut ledger = Ledger::open(&layout, &mut FixedEntropy).unwrap();
    let record = record(50);
    ledger.f1_latch_signing(&record).unwrap();
    ledger
        .store
        .connection
        .execute("DELETE FROM latch_meta", [])
        .unwrap();
    assert_eq!(
        ledger.f2_commit_signed(&record, Some(&header(&record)), b"fixture psbt", 7, None),
        Err(LedgerError::ReopenRequired)
    );
    assert_eq!(ledger.ensure_usable(), Err(LedgerError::ReopenRequired));
    assert_eq!(
        ledger
            .connection()
            .query_row("SELECT COUNT(*) FROM motions", [], |row| row
                .get::<_, usize>(0))
            .unwrap(),
        0
    );
}

fn checkpoint() -> crate::socket::recovery_state::RecoveryCheckpoint {
    use crate::socket::recovery_state::{RecoveryCheckpoint, State};
    RecoveryCheckpoint {
        plane: "table".into(),
        relay: "wss://fixture.example/".into(),
        publisher: [3; 32],
        scope: [4; 32],
        floor: 1,
        revision: 1,
        state: State::new(1),
    }
}
fn checkpoint_batch<'a>(
    recovery: &'a [crate::socket::recovery_state::RecoveryCheckpoint],
    seen: &'a [[u8; 32]],
) -> CommitBatch<'a> {
    CommitBatch {
        seen,
        recovery,
        ..Default::default()
    }
}
#[test]
fn advisory_supply_reopen_requires_both_exact_deliveries_on_the_same_routes() {
    let path = layout("tally-advertisement");
    let mut ledger = Ledger::open(&path, &mut FixedEntropy).unwrap();
    let scope = crate::motion::nonce_window::Scope {
        wallet: [1; 32],
        configuration: [2; 32],
        owner: bitcoin::secp256k1::SecretKey::from_slice(&[7; 32])
            .unwrap()
            .x_only_public_key(&bitcoin::secp256k1::Secp256k1::new())
            .0
            .serialize(),
        proposer: 0,
        scheme: crate::motion::nonce_window::Scheme::Musig2,
    };
    let allocation = crate::table::nonce_windows::open(
        &mut ledger,
        &crate::table::nonce_marker::MemoryMarker::default(),
        scope,
        [8; 32],
        1,
    )
    .unwrap()
    .id();
    let head = [2; 32];
    let routes = [3; 32];
    let offer_event = [4; 32];
    let head_event = [5; 32];
    let now = 2000;
    ledger
        .connection()
        .execute(
            "INSERT INTO fixed_owned_offers(window,body,seal,logical) VALUES(?1,X'01',X'02',?2)",
            rusqlite::params![allocation.as_slice(), head.as_slice()],
        )
        .unwrap();
    let row = |id| OutboxRow {
        event_id: id,
        event_json: b"{}",
        relay_list_hash: &routes,
        size_class: 2,
        created_at: now,
    };
    ledger
        .enqueue_tally_supply(&[row(&offer_event), row(&head_event)], allocation, head)
        .unwrap();
    // The second envelope already belongs to the original allocation.
    // Its conflict must roll back the first insert in the same transaction.
    let new_event = [91; 32];
    assert_eq!(
        ledger.enqueue_tally_supply(&[row(&new_event), row(&head_event)], [92; 16], head),
        Err(LedgerError::ContextMismatch),
    );
    assert_eq!(ledger.qualification_outbox_count().unwrap(), 2);
    assert_eq!(
        ledger.fixed_offer_window(&head_event).unwrap(),
        Some(allocation)
    );
    // Different events each acknowledged by one relay do not constitute a
    // majority for either event, even when their two relay sets differ.
    let targets = 0b111;
    for (event, mask, handed_off) in [
        (head_event, 0b001, false),
        (offer_event, 0b010, false),
        (head_event, 0b010, false),
        (offer_event, 0b100, true),
    ] {
        ledger
            .commit_inbound(CommitBatch {
                acknowledged: &[(event, mask)],
                ..checkpoint_batch(&[], &[])
            })
            .unwrap();
        assert_eq!(
            ledger
                .handed_off_offer_windows(&routes, targets)
                .unwrap()
                .contains(&allocation),
            handed_off
        );
    }
    assert!(!ledger
        .handed_off_offer_windows(&[9; 32], targets)
        .unwrap()
        .contains(&allocation));
    let logical_receipts: usize = ledger
        .connection()
        .query_row(
            "SELECT COUNT(*) FROM signing_message_receipts WHERE logical=?1",
            [head.as_slice()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        logical_receipts, 0,
        "physical Tally deliveries must remain independent"
    );
    for (event, complete) in [(offer_event, false), (head_event, true)] {
        assert!(!ledger
            .recently_delivered_tally_supply(allocation, head, &routes, now)
            .unwrap());
        ledger
            .commit_inbound(CommitBatch {
                published: &[event],
                ..checkpoint_batch(&[], &[])
            })
            .unwrap();
        assert_eq!(
            ledger
                .recently_delivered_tally_supply(allocation, head, &routes, now)
                .unwrap(),
            complete
        );
        let owed_before = ledger.qualification_outbox_count().unwrap();
        let repeated = [
            OutboxRow {
                created_at: now + 1,
                ..row(&offer_event)
            },
            OutboxRow {
                created_at: now + 1,
                ..row(&head_event)
            },
        ];
        ledger
            .enqueue_tally_supply(&repeated, allocation, head)
            .unwrap();
        assert_eq!(
            ledger.qualification_outbox_count().unwrap(),
            owed_before,
            "replaying an exact pair must not owe an accepted event again"
        );
        assert_eq!(
            ledger
                .recently_delivered_tally_supply(allocation, head, &routes, now)
                .unwrap(),
            complete
        );
    }
    drop(ledger);
    let ledger = Ledger::open(&path, &mut FixedEntropy).unwrap();
    assert!(ledger
        .handed_off_offer_windows(&routes, targets)
        .unwrap()
        .contains(&allocation));
    assert!(ledger
        .recently_delivered_tally_supply(allocation, head, &routes, now + 1)
        .unwrap());
    for (checkpoint, relays, at) in [
        (head, routes, now - 1),
        (head, routes, now + crate::table::republication::LIFETIME),
        (offer_event, routes, now),
        (head, head_event, now),
    ] {
        assert!(!ledger
            .recently_delivered_tally_supply(allocation, checkpoint, &relays, at)
            .unwrap());
    }
}

#[test]
fn recovery_progress_and_application_outcomes_share_one_atomic_f3() {
    let path = layout("recovery-atomic");
    let mut ledger = Ledger::open(&path, &mut FixedEntropy).unwrap();
    let cp = checkpoint();
    let id = [7; 32];
    let before = ledger.barriers().count();
    ledger.connection().execute_batch("CREATE TEMP TRIGGER fail_recovery BEFORE INSERT ON relay_recovery BEGIN SELECT RAISE(ABORT,'fixture'); END;").unwrap();
    assert!(ledger
        .commit_inbound(checkpoint_batch(&[cp.clone()], &[id]))
        .is_err());
    assert!(!ledger.seen(&id).unwrap());
    assert!(ledger.recovery_checkpoints().unwrap().is_empty());
    ledger
        .connection()
        .execute_batch("DROP TRIGGER fail_recovery;")
        .unwrap();
    ledger
        .commit_inbound(checkpoint_batch(&[cp.clone()], &[id]))
        .unwrap();
    assert!(ledger.seen(&id).unwrap());
    assert_eq!(ledger.recovery_checkpoints().unwrap(), vec![cp.clone()]);
    assert_eq!(ledger.barriers().count(), before + 1);
    drop(ledger);
    let mut ledger = Ledger::open(&path, &mut FixedEntropy).unwrap();
    assert!(ledger.seen(&id).unwrap());
    assert_eq!(ledger.recovery_checkpoints().unwrap(), vec![cp.clone()]);
    assert!(
        ledger
            .commit_inbound(checkpoint_batch(&[cp], &[[8; 32]]))
            .is_err(),
        "stale receipt overwrote a newer record"
    );
    assert!(!ledger.seen(&[8; 32]).unwrap());
}
#[test]
fn invalid_optional_progress_reconstructs_without_resetting_wallet_facts() {
    let path = layout("recovery-invalid");
    let mut ledger = Ledger::open(&path, &mut FixedEntropy).unwrap();
    let cp = checkpoint();
    ledger
        .commit_inbound(checkpoint_batch(&[cp.clone()], &[[8; 32]]))
        .unwrap();
    ledger
        .connection()
        .execute("UPDATE relay_recovery SET checkpoint=x'00'", [])
        .unwrap();
    drop(ledger);
    let mut ledger = Ledger::open(&path, &mut FixedEntropy).unwrap();
    assert!(ledger.recovery_checkpoints().unwrap().is_empty());
    assert!(ledger.seen(&[8; 32]).unwrap());
    ledger
        .commit_inbound(checkpoint_batch(&[cp.clone()], &[]))
        .unwrap();
    assert_eq!(ledger.recovery_checkpoints().unwrap(), vec![cp]);
}

#[test]
fn bounded_cache_eviction_does_not_fail_an_active_couriers_next_f3() {
    let path = layout("recovery-eviction");
    let mut ledger = Ledger::open(&path, &mut FixedEntropy).unwrap();
    let mut active = checkpoint();
    ledger
        .commit_inbound(checkpoint_batch(&[active.clone()], &[]))
        .unwrap();
    let replacements: Vec<_> = (0..160)
        .map(|i| {
            let mut cp = checkpoint();
            cp.relay = format!("wss://fixture-{i}.example/");
            cp
        })
        .collect();
    ledger
        .commit_inbound(checkpoint_batch(&replacements, &[]))
        .unwrap();
    let saved = ledger.recovery_checkpoints().unwrap();
    assert_eq!(saved.len(), 160);
    assert!(!saved.iter().any(|cp| cp.relay == active.relay));
    active.revision += 1;
    ledger
        .commit_inbound(checkpoint_batch(&[active.clone()], &[[9; 32]]))
        .unwrap();
    assert!(ledger.seen(&[9; 32]).unwrap());
    assert!(ledger.recovery_checkpoints().unwrap().contains(&active));
    assert_eq!(ledger.recovery_checkpoints().unwrap().len(), 160);
}

#[test]
fn a_full_journal_is_refused_before_any_write() {
    let layout = layout("full-journal");
    let ledger = Ledger::open(&layout, &mut FixedEntropy).unwrap();
    assert_eq!(
        ledger.log_capacity,
        log::MAX_LOG_BYTES,
        "the advertised journal bound is the one a fresh store carries"
    );
    let install = ledger.store.install;
    drop(ledger);

    // Fill the journal to its advertised bound with complete, verified entries.
    // One record repeated: a Released entry absorbs into the same index slot
    // every time and reserves no completion, so the index stays small while the
    // file does not, and the refusal below is about the file alone.
    let filler = |seed: u8, outpoints: u32| {
        super::super::proposal_journal::Record::Authorization(
            LatchRecord {
                txid: Txid::from_byte_array([seed; 32]),
                outpoints: (0..outpoints)
                    .map(|vout| OutPoint {
                        txid: Txid::from_byte_array([0xf2; 32]),
                        vout,
                    })
                    .collect(),
                state: LatchState::Released,
            }
            .fixture_authorization(),
        )
        .encode()
        .unwrap()
    };
    let mut bytes = std::fs::read(&layout.log).unwrap();
    let parsed = log::parse(&bytes, &install).unwrap();
    let (mut sequence, mut head) = (parsed.next_sequence(), parsed.head);
    // The widest payload first, then the narrowest, so nothing an ordinary
    // append could still fit is left over.
    for payload in [filler(0xf1, 32), filler(0xf3, 1)] {
        loop {
            let entry = log::encode(&install, sequence, &head, &payload).unwrap();
            if bytes.len() + entry.len() > log::MAX_LOG_BYTES {
                break;
            }
            head = entry[entry.len() - 32..].try_into().unwrap();
            bytes.extend_from_slice(&entry);
            sequence += 1;
        }
    }
    std::fs::write(&layout.log, &bytes).unwrap();

    let mut ledger = Ledger::open(&layout, &mut FixedEntropy).unwrap();
    let first = record(1);
    let before = std::fs::read(&layout.log).unwrap();
    assert!(
        before.len() <= log::MAX_LOG_BYTES
            && log::MAX_LOG_BYTES - before.len() < frame_length(&first),
        "the journal is full: {} of {} bytes",
        before.len(),
        log::MAX_LOG_BYTES
    );
    assert_eq!(ledger.f1_latch_signing(&first), Err(LedgerError::Capacity));
    assert!(
        std::fs::read(&layout.log).unwrap() == before,
        "a refused append writes nothing, not even a repair"
    );
    assert!(ledger
        .latch()
        .unwrap()
        .holder(&first.outpoints[0])
        .is_none());
    // The log is still exactly what it was, and still parses.
    assert_eq!(
        log::parse(&before, &install).unwrap().clean_length,
        before.len()
    );
    drop(ledger);
    let _ = std::fs::remove_dir_all(layout.log.parent().unwrap());
}
