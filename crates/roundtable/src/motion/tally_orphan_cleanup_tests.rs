//! Interrupted allocations carry negative duties but no Generated supply header.
use super::*;
use crate::motion::nonce_window::Descriptor;

fn orphan() -> (NoticeFixture, Descriptor, MarkerKey) {
    let mut f = NoticeFixture::new();
    let scope = crate::store::tally_supply::scope(&f.offer.header);
    let descriptor =
        crate::table::nonce_windows::open(&mut f.ledger, &f.marker, scope, [91; 32], 2).unwrap();
    let key = MarkerKey {
        history: crate::motion::nonce_window::digest(
            b"consumption-marker",
            &f.ledger.history_identity(),
        ),
        stream: descriptor.id(),
    };
    // An inert cached row lets the test distinguish the journal and SQL duties.
    f.ledger
        .connection()
        .execute(
            "INSERT INTO fixed_owned_offers(window,body,seal,logical) VALUES(?1,X'',X'',?2)",
            rusqlite::params![key.stream.as_slice(), [71u8; 32].as_slice()],
        )
        .unwrap();
    (f, descriptor, key)
}
fn cached(ledger: &Ledger, id: [u8; 16]) -> bool {
    ledger
        .connection()
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM fixed_owned_offers WHERE window=?1)",
            [id.as_slice()],
            |r| r.get(0),
        )
        .unwrap()
}
fn work(f: &NoticeFixture) -> MaintenanceRequest {
    match f
        .owner
        .prepare_orphan_cleanup(&f.ledger, &f.policy, 1)
        .unwrap()
    {
        Step::Maintenance(work) => work,
        Step::Ready(_) => panic!("orphan must retain an explicit cleanup duty"),
    }
}
fn recover(f: &mut NoticeFixture) {
    f.owner = Owner::new(&mut SequenceEntropy(90)).unwrap();
    let mut flight = work(f)
        .dispatch(
            &mut f.ledger,
            &f.marker,
            journal_worker::Reservation::new().unwrap(),
        )
        .unwrap();
    drain(&mut flight, &mut f.ledger, &f.marker).unwrap();
}

#[test]
fn tally_orphan_plan_pins_scope_opening_revision_and_live_owner_without_effects() {
    for change in ["sql", "reopen", "foreign", "closed"] {
        let (mut f, descriptor, k) = orphan();
        let supply = f.ledger.tally_supply().unwrap();
        let windows = f.ledger.nonce_windows().unwrap();
        let journal = std::fs::read(&f.root.layout().log).unwrap();
        let mut wrong = descriptor.scope.clone();
        wrong.owner = [0; 32];
        assert!(f
            .ledger
            .tally_orphan_allocation_read(k.stream, &wrong)
            .is_err());
        let generated = supply.windows.values().next().unwrap().allocation;
        assert!(f
            .ledger
            .tally_orphan_allocation_read(generated, &descriptor.scope)
            .is_err());
        let request = work(&f);
        assert_eq!(f.ledger.nonce_windows().unwrap(), windows);
        assert_eq!(std::fs::read(&f.root.layout().log).unwrap(), journal);
        let mut other = NoticeFixture::new();
        match change {
            "sql" => changed_sql(&f.ledger),
            "reopen" => f.reopen(),
            "closed" => f.owner.close(),
            _ => {}
        }
        let ledger = if change == "foreign" {
            &mut other.ledger
        } else {
            &mut f.ledger
        };
        assert!(matches!(
            request.dispatch(
                ledger,
                &f.marker,
                journal_worker::Reservation::new().unwrap()
            ),
            Err(Error::Closed | Error::Storage(LedgerError::StaleProposal))
        ));
        assert_eq!(f.marker.read(k).unwrap(), Some(0));
        assert_eq!(f.ledger.tally_supply().unwrap(), supply);
        assert!(cached(&f.ledger, k.stream));
    }
}

#[test]
fn tally_orphan_each_receipt_precedes_sql_cleanup_and_never_creates_supply() {
    let (mut f, _, k) = orphan();
    let supply = f.ledger.tally_supply().unwrap();
    let generation = f.ledger.nonce_windows().unwrap().last_generation;
    let marker = TracedMarker::new(&f.marker, None);
    let (lane, observed, release) = journal_worker::Reservation::gated();
    let mut flight = work(&f).dispatch(&mut f.ledger, &marker, lane).unwrap();
    assert_eq!(marker.count(), 0, "dispatch cannot perform marker work");
    for expected in [Some(1 << 32), None] {
        let until = Instant::now() + Duration::from_secs(3);
        loop {
            assert!(one_turn(&mut flight, &mut f.ledger, &marker).is_pending());
            if observed.try_recv().is_ok() {
                break;
            }
            assert!(Instant::now() < until);
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(f.marker.read(k).unwrap(), expected);
        assert!(
            cached(&f.ledger, k.stream),
            "SQL removal must wait for durable nonce cleanup"
        );
        assert!(!flight.ready());
        f.owner.close();
        release.send(()).unwrap();
    }
    drain(&mut flight, &mut f.ledger, &marker).unwrap();
    assert!(!cached(&f.ledger, k.stream));
    assert_eq!(f.ledger.tally_supply().unwrap(), supply);
    let windows = f.ledger.nonce_windows().unwrap();
    assert!(!windows.windows.contains_key(&k.stream));
    assert_eq!(windows.last_generation, generation);
    drop(flight);
    f.reopen();
    assert_eq!(f.ledger.nonce_windows().unwrap(), windows);
    assert_eq!(f.ledger.tally_supply().unwrap(), supply);
}

#[test]
fn tally_orphan_failed_each_append_requires_reopen_and_recovers_negative_facts() {
    for failed in 0..2 {
        let (mut f, _, k) = orphan();
        let supply = f.ledger.tally_supply().unwrap();
        let generation = f.ledger.nonce_windows().unwrap().last_generation;
        let (lane, observed, release) = journal_worker::Reservation::gated();
        let mut flight = work(&f).dispatch(&mut f.ledger, &f.marker, lane).unwrap();
        for stage in 0..=failed {
            wait_for_append(&mut flight, &mut f.ledger, &f.marker, &observed);
            if stage < failed {
                release.send(()).unwrap();
            }
        }
        let held = f.root.0.join("held-journal");
        std::fs::rename(&f.root.layout().log, &held).unwrap();
        release.send(()).unwrap();
        for _ in 0..2 {
            assert!(matches!(
                drain(&mut flight, &mut f.ledger, &f.marker),
                Err(Error::Storage(LedgerError::ReopenRequired))
            ));
        }
        assert!(cached(&f.ledger, k.stream));
        assert_eq!(
            f.marker.read(k).unwrap(),
            if failed == 0 { Some(1 << 32) } else { None }
        );
        std::fs::rename(held, &f.root.layout().log).unwrap();
        drop(flight);
        f.reopen();
        recover(&mut f);
        assert!(!cached(&f.ledger, k.stream));
        assert_eq!(f.marker.read(k).unwrap(), None);
        assert_eq!(
            f.ledger.nonce_windows().unwrap().last_generation,
            generation
        );
        assert_eq!(f.ledger.tally_supply().unwrap(), supply);
    }
}

#[test]
fn tally_orphan_missing_or_ambiguous_marker_never_initializes_or_retries_a_claim() {
    for failed in [None, Some("park"), Some("remove")] {
        let (mut f, _, k) = orphan();
        let supply = f.ledger.tally_supply().unwrap();
        if failed.is_none() {
            f.marker.remove(k).unwrap();
        }
        let marker = TracedMarker::new(&f.marker, failed);
        let mut flight = work(&f)
            .dispatch(
                &mut f.ledger,
                &marker,
                journal_worker::Reservation::new().unwrap(),
            )
            .unwrap();
        let result = drain(&mut flight, &mut f.ledger, &marker);
        if failed.is_some() {
            assert!(result.is_err());
            let count = marker.count();
            assert!(drain(&mut flight, &mut f.ledger, &marker).is_err());
            assert_eq!(
                marker.count(),
                count,
                "ambiguous marker operation cannot be repeated"
            );
            drop(flight);
            drop(marker);
            f.reopen();
            recover(&mut f);
        } else {
            result.unwrap();
        }
        assert_eq!(f.marker.read(k).unwrap(), None);
        assert!(!f
            .ledger
            .nonce_windows()
            .unwrap()
            .windows
            .contains_key(&k.stream));
        assert_eq!(f.ledger.tally_supply().unwrap(), supply);
    }
}

#[test]
fn tally_orphan_sql_failure_leaves_only_an_inert_cache_row_for_restart_cleanup() {
    let (mut f, _, k) = orphan();
    let supply = f.ledger.tally_supply().unwrap();
    f.ledger.connection().execute_batch("CREATE TRIGGER refuse_orphan_delete BEFORE DELETE ON fixed_owned_offers BEGIN SELECT RAISE(ABORT,'held cache'); END;").unwrap();
    let mut flight = work(&f)
        .dispatch(
            &mut f.ledger,
            &f.marker,
            journal_worker::Reservation::new().unwrap(),
        )
        .unwrap();
    assert!(drain(&mut flight, &mut f.ledger, &f.marker).is_err());
    assert!(cached(&f.ledger, k.stream));
    assert_eq!(f.marker.read(k).unwrap(), None);
    assert!(!f
        .ledger
        .nonce_windows()
        .unwrap()
        .windows
        .contains_key(&k.stream));
    drop(flight);
    // Reopening with the original deletion failure still in effect preserves
    // the wallet. Once the cache is writable, another open completes recovery.
    f.reopen();
    assert!(cached(&f.ledger, k.stream));
    assert_eq!(f.ledger.tally_supply().unwrap(), supply);
    f.ledger
        .connection()
        .execute_batch("DROP TRIGGER refuse_orphan_delete")
        .unwrap();
    f.reopen();
    assert!(!cached(&f.ledger, k.stream));
    assert_eq!(f.ledger.tally_supply().unwrap(), supply);
}

#[test]
fn tally_orphan_allocation_selection_yields_cleanup_before_any_new_generation() {
    let (mut f, _, k) = orphan();
    let source = factory(&f.rig, 1);
    let supplier = Supplier {
        policy: &f.policy,
        owner: 1,
        seal: &f.rig.owners[1],
        preprocessor: &source,
    };
    let before = f.ledger.nonce_windows().unwrap();
    let request = match f
        .owner
        .prepare_allocation(
            &mut f.ledger,
            &f.marker,
            &supplier,
            &facts(4, 100),
            &mut SequenceEntropy(100),
        )
        .unwrap()
    {
        Step::Maintenance(work) => work,
        Step::Ready(_) => panic!("new allocation cannot bypass an interrupted allocation"),
    };
    assert_eq!(f.ledger.nonce_windows().unwrap(), before);
    let mut flight = request
        .dispatch(
            &mut f.ledger,
            &f.marker,
            journal_worker::Reservation::new().unwrap(),
        )
        .unwrap();
    drain(&mut flight, &mut f.ledger, &f.marker).unwrap();
    assert!(!f
        .ledger
        .nonce_windows()
        .unwrap()
        .windows
        .contains_key(&k.stream));
    assert_eq!(
        f.ledger.nonce_windows().unwrap().last_generation,
        before.last_generation
    );
}
