use super::*;
use crate::table::member::TallyProposalReadiness as R;

#[test]
fn three_of_five_discovery_overlaps_original_reads_and_drops_both_on_new_intent() {
    let (mut members, layouts, wallet, psbt) = setup_threshold(3);
    let history = Arc::new(Mutex::new(History::default()));
    attach(&mut members, &history);
    let member = &mut members[0];
    let first = member
        .review_payment_at(&wallet, &psbt.serialize(), "first", NOW)
        .unwrap();
    member
        .schedule_tally_proposal_discovery(&first.txid())
        .unwrap();
    member.tally_test_drive_peer(NOW).unwrap();
    let original = member.tally_peer_read_token().unwrap();
    member.tally_test_drive_peer(NOW).unwrap();
    assert!(member.tally_test_has_prefetched_peer());
    let next = member.tally_peer_read_token().unwrap();
    assert!(!member.poll_tally_peer_read_exact(&original, NOW).unwrap());

    let mut other = psbt;
    other.unsigned_tx.output[0].value -= bitcoin::Amount::from_sat(1);
    let other = member
        .review_payment_at(&wallet, &other.serialize(), "other", NOW)
        .unwrap();
    member
        .schedule_tally_proposal_discovery(&other.txid())
        .unwrap();
    assert!(!member.tally_test_has_prefetched_peer());
    assert!(!member.poll_tally_peer_read_exact(&next, NOW).unwrap());
    assert!(!member.poll_tally_peer_read_exact(&original, NOW).unwrap());
    assert!(member
        .ledger
        .exact_authorization(&first.txid())
        .unwrap()
        .is_none());
    drop(members);
    for layout in layouts {
        std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
    }
}

fn ready(musig: bool) -> (ApprovalFixture, ReviewedPayment, Vec<u8>) {
    ready_count(musig, 2)
}

fn ready_count(musig: bool, count: usize) -> (ApprovalFixture, ReviewedPayment, Vec<u8>) {
    let setup = if musig {
        setup_mode(true)
    } else {
        setup_quorum(2, count)
    };
    ready_setup(setup, 1)
}

fn ready_setup<W: WalletView>(
    setup: (Vec<Member>, Vec<StoreLayout>, W, Psbt),
    minimum_owners: usize,
) -> (ApprovalFixture<W>, ReviewedPayment, Vec<u8>) {
    let (mut members, layouts, wallet, psbt) = setup;
    let history = Arc::new(Mutex::new(History::default()));
    attach(&mut members, &history);
    let policy = members[0].ledger.tally_policy().unwrap().unwrap();
    let mut now = NOW;
    // Publish initial real supply, then stop the owner while the proposer
    // completes discovery. Its original live read must survive the refill.
    let mut available = false;
    for _ in 0..100 {
        now += 1;
        for m in &mut members {
            tick(m, &wallet, &history, None, now);
        }
        let m = &members[0];
        let view = m.tally.as_ref().unwrap().view.as_ref().unwrap();
        if m.ledger
            .tally_peer_candidates(&policy, &m.stream, 0, view)
            .unwrap()
            .iter()
            .map(|(owner, _, _)| *owner)
            .collect::<BTreeSet<_>>()
            .len()
            >= minimum_owners
        {
            available = true;
            break;
        }
    }
    assert!(available);
    let review = members[0]
        .review_payment_at(&wallet, &psbt.serialize(), "refill during review", now)
        .unwrap();
    let txid = review.txid();
    let mut ready = false;
    for _ in 0..100 {
        now += 1;
        tick(&mut members[0], &wallet, &history, Some(txid), now);
        if members[0].tally_proposal_readiness(&wallet, &txid).unwrap() == Some(R::Ready) {
            ready = true;
            break;
        }
    }
    assert!(ready);
    let stored = members[0].ledger.motion(&txid).unwrap().unwrap();
    let context = members[0].fixed_context(&wallet, &stored.psbt, 0).unwrap();
    let original_plan = members[0]
        .tally_select_proposer_plan(&context, &stored)
        .unwrap()
        .encode()
        .unwrap();

    (
        ApprovalFixture {
            members,
            layouts,
            wallet,
            history,
            txid,
            now,
        },
        review,
        original_plan,
    )
}

/// Public selection cost on an actual six-group/two-input candidate. It does
/// not qualify worst-case history, application pacing or the G3 unit catalogue.
#[test]
#[ignore = "diagnostic; twelve public selection samples, not G3 qualification"]
fn tally_readiness_six_group_public_selection_cost() {
    let (members, layouts, wallet, psbt) = setup_threshold(3);
    let (wallet, psbt) = crash_wallet(members[0].frost_policy().unwrap(), wallet, psbt);
    let (mut f, review, original_plan) = ready_setup((members, layouts, wallet, psbt), 4);
    let m = &mut f.members[0];
    let policy = m.ledger.tally_policy().unwrap().unwrap();
    let stored = m.ledger.motion(&f.txid).unwrap().unwrap();
    let original = crate::motion::sign_protocol::Manifest::decode(&original_plan).unwrap();
    assert_eq!(
        original.groups.iter().map(|g| g.mask).collect::<Vec<_>>(),
        [7, 11, 13, 19, 21, 25]
    );
    assert_eq!(original.groups[0].inputs.len(), 2);
    let proofs = (1..5)
        .map(|owner| m.tally_test_peer_refresh_state(owner).0.unwrap())
        .collect::<Vec<_>>();
    let journal = m.ledger.fixed_test_journal().journal_bytes();
    let history = f.history.lock().unwrap().events.clone();
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    for n in 0..12 {
        // These observations precede any approval/vector. Refreshing this
        // advisory Bitcoin sample does not renew any peer read or private act.
        sample(m, 150);
        let context = m.fixed_context(&f.wallet, &stored.psbt, 0).unwrap();
        let began = Instant::now();
        let supply = m
            .ledger
            .tally_peer_supply(
                &policy,
                &m.stream,
                0,
                m.tally.as_ref().unwrap().view.as_ref().unwrap(),
            )
            .unwrap();
        eprintln!(
            "Selection public cost: sample={n} phase=inventory work_us={}",
            began.elapsed().as_micros()
        );
        assert_eq!(
            supply
                .candidates
                .iter()
                .map(|(owner, _, _)| *owner)
                .collect::<BTreeSet<_>>()
                .len(),
            4
        );
        let began = Instant::now();
        let plan = m.tally_select_proposer_plan(&context, &stored).unwrap();
        eprintln!(
            "Selection public cost: sample={n} phase=plan work_us={}",
            began.elapsed().as_micros()
        );
        assert_eq!(plan.encode().unwrap(), original_plan);
        let began = Instant::now();
        m.tally_approval_preflight(&f.wallet, &review).unwrap();
        eprintln!(
            "Selection public cost: sample={n} phase=preflight work_us={}",
            began.elapsed().as_micros()
        );
        assert_eq!(
            (1..5)
                .map(|owner| m.tally_test_peer_refresh_state(owner).0.unwrap())
                .collect::<Vec<_>>(),
            proofs
        );
        assert!((1..5).all(|owner| m.tally_test_peer_current(owner)));
        assert!(m.ledger.exact_authorization(&f.txid).unwrap().is_none());
        assert!(m
            .ledger
            .fixed_proposer_for_payment(&f.txid, 0)
            .unwrap()
            .is_none());
    }
    assert_eq!(m.ledger.fixed_test_journal().journal_bytes(), journal);
    assert_eq!(f.history.lock().unwrap().events, history);
    assert!(capture.entries().is_empty());
    drop(f.members);
    for layout in f.layouts {
        std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
    }
}

fn refresh_before_approval(f: &mut ApprovalFixture) {
    let m = &mut f.members[0];
    let timeout = Duration::from_millis(u64::from(m.tally.as_ref().unwrap().policy.timeout_ms));
    m.tally_test_shorten_peer_read(1, timeout / 4);
    m.tally_test_drive_peer(f.now).unwrap();
    assert_eq!(m.tally_test_discovery_state(), (true, true, 1));
}

#[test]
fn tally_readiness_unchanged_inventory_reuses_only_decoding() {
    for musig in [false, true] {
        let (mut f, review, plan) = ready(musig);
        let m = &mut f.members[0];
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        // Warm the same actual row under the live original proof.
        sample(m, 150);
        assert_eq!(
            m.tally_proposal_readiness(&f.wallet, &f.txid).unwrap(),
            Some(R::Ready)
        );
        let deadline = m.tally_test_peer_refresh_state(1).0.unwrap();
        let before = crate::motion::tally_inventory::test_decodes();
        m.tally_approval_preflight(&f.wallet, &review).unwrap();
        assert_eq!(
            crate::motion::tally_inventory::test_decodes(),
            before,
            "an identical freshly read inventory must not repeat its decoding/authentication"
        );
        assert_eq!(m.tally_test_peer_refresh_state(1).0, Some(deadline));
        assert!(m.ledger.exact_authorization(&f.txid).unwrap().is_none());
        // The parsing result must not preserve the live proof's permission.
        m.tally_test_shorten_peer_read(1, Duration::ZERO);
        assert_eq!(
            m.tally_proposal_readiness(&f.wallet, &f.txid).unwrap(),
            Some(R::Checking)
        );
        assert!(m
            .commit_approval(&f.wallet, &Chain, &review, f.now)
            .is_err());
        assert!(m
            .ledger
            .fixed_proposer_for_payment(&f.txid, 0)
            .unwrap()
            .is_none());
        assert!(!plan.is_empty() && capture.entries().is_empty());
        drop(f.members);
        for layout in f.layouts {
            std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
        }
    }
}

#[test]
fn tally_readiness_inventory_reuse_reads_current_rows_and_scope() {
    for musig in [false, true] {
        let (mut f, review, _) = ready(musig);
        let m = &mut f.members[0];
        let policy = m.ledger.tally_policy().unwrap().unwrap();
        let stream = m.stream.clone();
        let original = m.ledger.tally_peer_head(&policy, &stream, 1, 0).unwrap();
        assert!(original.is_some());
        let (id, bytes): (Vec<u8>, Vec<u8>) = m
            .ledger
            .connection()
            .query_row(
                "SELECT id,body FROM tally_peer_inventory WHERE owner=1 AND proposer=0",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let wrong = crate::crypto::stream::StreamKey::derive(
            crate::crypto::stream::Plane::Table,
            &[0x83; 32],
            &policy.wallet,
        )
        .unwrap();
        assert!(
            m.ledger.tally_peer_head(&policy, &wrong, 1, 0).is_err(),
            "wrong stream must not reuse authentication"
        );
        let mut changed = policy.clone();
        changed.timeout_ms += 1;
        assert!(
            m.ledger
                .tally_peer_head(&changed, &stream, 1, 0)
                .unwrap()
                .is_none(),
            "another policy has no cached row"
        );
        for missing in [false, true] {
            sample(m, 150);
            if missing {
                m.ledger
                    .connection()
                    .execute(
                        "DELETE FROM tally_peer_inventory WHERE id=?1",
                        [id.as_slice()],
                    )
                    .unwrap();
                assert!(m
                    .ledger
                    .tally_peer_head(&policy, &stream, 1, 0)
                    .unwrap()
                    .is_none());
            } else {
                m.ledger
                    .connection()
                    .execute(
                        "UPDATE tally_peer_inventory SET body=x'00' WHERE id=?1",
                        [id.as_slice()],
                    )
                    .unwrap();
                assert!(m.ledger.tally_peer_head(&policy, &stream, 1, 0).is_err());
            }
            assert!(m.tally_approval_preflight(&f.wallet, &review).is_err());
            assert!(m
                .commit_approval(&f.wallet, &Chain, &review, f.now)
                .is_err());
            assert!(m.ledger.exact_authorization(&f.txid).unwrap().is_none());
            m.ledger.connection().execute(
                "INSERT INTO tally_peer_inventory(id,policy,owner,proposer,body) VALUES(?1,?2,1,0,?3) ON CONFLICT(id) DO UPDATE SET body=excluded.body",
                rusqlite::params![id, policy.id().unwrap().as_slice(), bytes]).unwrap();
            assert_eq!(
                m.ledger.tally_peer_head(&policy, &stream, 1, 0).unwrap(),
                original
            );
        }
        // Entry and byte eviction are covered by the cache resource-policy
        // test, including nineteen small scopes and four full-size rows. This
        // readiness test keeps the current-row/scope/permission checks above.
        // Reopening the Ledger starts with no decoded objects from its old
        // opening. The original authenticated data remains readable.
        restart(m, &f.layouts[0], "inventory-decoding");
        let before = crate::motion::tally_inventory::test_decodes();
        assert_eq!(
            m.ledger.tally_peer_head(&policy, &stream, 1, 0).unwrap(),
            original
        );
        assert!(crate::motion::tally_inventory::test_decodes() > before);
        assert!(capture.entries().is_empty());
        drop(f.members);
        for layout in f.layouts {
            std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
        }
    }
}

fn discovery_retired_with_original_plan(f: &mut ApprovalFixture, original_plan: &[u8]) {
    let m = &mut f.members[0];
    let bound = m
        .ledger
        .fixed_proposer_for_payment(&f.txid, 0)
        .unwrap()
        .unwrap();
    assert_eq!(m.ledger.fixed_read(&bound.plan).unwrap(), original_plan);
    assert!(m.ledger.exact_authorization(&f.txid).unwrap().is_some());
    assert_eq!(
        m.tally_test_discovery_state(),
        (false, false, 0),
        "saved proposer plan must end advisory discovery without a later UI selection call"
    );
    m.clear_tally_chain();
    for _ in 0..3 {
        assert!(!m.poll_tally_peer_read(f.now).unwrap());
        m.tally_test_drive_peer(f.now).unwrap();
        assert_eq!(m.tally_test_discovery_state(), (false, false, 0));
    }
    assert_eq!(m.ledger.fixed_read(&bound.plan).unwrap(), original_plan);
}

#[test]
fn tally_peer_discovery_ends_when_original_proposer_plan_is_adopted() {
    for musig in [false, true] {
        let (mut f, review, original_plan) = ready(musig);
        refresh_before_approval(&mut f);
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        f.members[0]
            .commit_approval(&f.wallet, &Chain, &review, f.now)
            .unwrap();
        drain_storage(&mut f.members[0]).unwrap();
        // No readiness/selection call follows commit. Stop the obsolete read
        // at durable adoption, before any private output or courier work.
        discovery_retired_with_original_plan(&mut f, &original_plan);
        assert!(capture.entries().is_empty());
        drop(f.members);
        for layout in f.layouts {
            std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
        }
    }
}

#[test]
fn tally_peer_discovery_waits_for_original_proposer_write_before_retiring() {
    for musig in [false, true] {
        let (mut f, review, original_plan) = ready(musig);
        refresh_before_approval(&mut f);
        let original = f.members[0].tally_test_pending_peer().unwrap();
        let (lane, observed, release) =
            crate::store::orderings::journal_worker::Reservation::gated_once();
        f.members[0].tally_test_next_proposer_lane(lane);
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        f.members[0]
            .commit_approval(&f.wallet, &Chain, &review, f.now)
            .unwrap();
        let until = Instant::now() + Duration::from_secs(5);
        loop {
            assert!(!f.members[0].poll_tally_storage_completion().unwrap());
            if observed.try_recv().is_ok() {
                break;
            }
            assert!(
                Instant::now() < until,
                "proposer write did not reach its gate"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        for _ in 0..3 {
            assert!(!f.members[0].poll_tally_storage_completion().unwrap());
            assert!(!f.members[0].poll_tally_peer_read(f.now).unwrap());
            assert_eq!(f.members[0].tally_test_pending_peer(), Some(original));
            assert_eq!(f.members[0].tally_test_discovery_state(), (true, true, 1));
        }
        release.send(()).unwrap();
        drain_storage(&mut f.members[0]).unwrap();
        discovery_retired_with_original_plan(&mut f, &original_plan);
        assert!(capture.entries().is_empty());
        drop(f.members);
        for layout in f.layouts {
            std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
        }
    }
}

/// Run one read of another member's record from just after it begins to its
/// end, closing every relay socket at the given check (zero: never). Returns
/// the member read and how many times the sockets were checked during it.
fn peer_read_with_sockets_lost_at(f: &mut ApprovalFixture, at: usize) -> (u8, usize) {
    let (checks, lost_at, lost) = {
        let history = f.history.lock().unwrap();
        (
            history.socket_checks.clone(),
            history.sockets_lost_at_check.clone(),
            history.sockets_lost.clone(),
        )
    };
    lost.store(false, Ordering::Release);
    lost_at.store(0, Ordering::Release);
    let m = &mut f.members[0];
    // Starting a read forgets earlier results and skips, as their expiry would.
    m.tally_test_begin_peer_read(f.now).unwrap();
    let (owner, _) = m.tally_test_pending_peer().unwrap();
    checks.store(0, Ordering::Release);
    lost_at.store(at, Ordering::Release);
    for _ in 0..200 {
        if m.tally_test_pending_peer().is_none() {
            break;
        }
        // The host calls this poll from a relay job, and ends the session on
        // any error that is not a storage wait.
        if let Err(error) = m.poll_tally_peer_read(f.now) {
            panic!("sockets closing at check {at} made the poll fail: {error:?}");
        }
        if m.storage_pending() {
            drain_storage(m).unwrap();
        }
    }
    assert!(m.tally_test_pending_peer().is_none(), "check {at}");
    let checks = checks.load(Ordering::Acquire);
    lost_at.store(0, Ordering::Release);
    (owner, checks)
}

/// A relay can close its socket at any instant of a read of another member's
/// record once it has begun, including between the last relay's answer and
/// the read's adoption. Whenever it happens, that read is unavailable: nothing
/// is adopted, that member is skipped for a while, and the poll never fails.
#[test]
fn tally_peer_read_survives_relay_sockets_closing_at_any_instant() {
    for musig in [false, true] {
        let (mut f, _, _) = ready(musig);
        let (owner, healthy) = peer_read_with_sockets_lost_at(&mut f, 0);
        // (wanted, pending, adopted reads)
        assert_eq!(f.members[0].tally_test_discovery_state(), (true, false, 1));
        assert!(!f.members[0].tally_test_peer_skipped(owner));
        assert!(healthy > 0);
        let mut lost_reads = 0;
        for at in 1..=healthy + 4 {
            let (owner, checks) = peer_read_with_sockets_lost_at(&mut f, at);
            let m = &mut f.members[0];
            if checks < at {
                // The read finished before the sockets closed.
                assert_eq!(m.tally_test_discovery_state(), (true, false, 1), "{at}");
                continue;
            }
            lost_reads += 1;
            assert_eq!(
                m.tally_test_discovery_state(),
                (true, false, 0),
                "a read whose socket closed is not adopted ({at})"
            );
            assert!(m.tally_test_peer_skipped(owner), "{at}");
            // The ordinary turn starts no new read of a skipped member, with
            // the relays back or not, and reports no error either.
            f.history
                .lock()
                .unwrap()
                .sockets_lost
                .store(false, Ordering::Release);
            m.tally_test_drive_peer(f.now).unwrap();
            assert_eq!(m.tally_test_discovery_state(), (true, false, 0), "{at}");
        }
        assert!(lost_reads >= healthy, "every check of a read was covered");
        // Once the skip has passed, the next read is adopted as usual.
        let (owner, _) = peer_read_with_sockets_lost_at(&mut f, 0);
        assert_eq!(f.members[0].tally_test_discovery_state(), (true, false, 1));
        assert!(f.members[0].tally_test_peer_current(owner));
        drop(f.members);
        for layout in f.layouts {
            std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
        }
    }
}

/// What the wallet says before any payment is drafted: which member's device has to run
/// before this one can start a payment. It names the member while this device holds none of
/// their signing data, and nobody once it does.
#[test]
fn tally_send_waiting_seats_names_a_member_until_its_signing_data_arrives() {
    for musig in [false, true] {
        let (mut members, layouts, wallet, _psbt) = if musig {
            setup_mode(true)
        } else {
            setup_quorum(2, 2)
        };
        let history = Arc::new(Mutex::new(History::default()));
        attach(&mut members, &history);
        let mut now = NOW;
        // Only this member's device runs. It has a chain reading and nothing from the other.
        for _ in 0..10 {
            now += 1;
            tick(&mut members[0], &wallet, &history, None, now);
        }
        assert_eq!(members[0].tally_send_waiting_seats(), vec![1], "musig={musig}");
        // The other member's device runs: opening the app is all it takes.
        let mut waiting = vec![1];
        for _ in 0..100 {
            now += 1;
            for m in &mut members {
                tick(m, &wallet, &history, None, now);
            }
            waiting = members[0].tally_send_waiting_seats();
            if waiting.is_empty() {
                break;
            }
        }
        assert!(waiting.is_empty(), "musig={musig}: {waiting:?}");
        drop(members);
        for layout in layouts {
            std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
        }
    }
}

/// A history that lost its newest record needs nobody else to act. The proposer's own
/// read of that member's newest record, made whenever it prepares a payment, offers the
/// record to the store again, and the history answers once it is kept.
#[test]
fn tally_peer_read_brings_back_a_history_that_lost_its_newest_record() {
    for musig in [false, true] {
        let (mut f, _, _) = ready(musig);
        let (owner, _) = peer_read_with_sockets_lost_at(&mut f, 0);
        let policy = f.members[0].ledger.tally_policy().unwrap().unwrap();
        let history = |f: &ApprovalFixture| {
            let m = &f.members[0];
            let (incomplete, heads) = m
                .ledger
                .tally_session_heads(&policy, &m.stream, owner)
                .unwrap();
            (
                incomplete,
                heads.iter().map(|h| h.checkpoint().sequence).max(),
            )
        };
        let (incomplete, newest) = history(&f);
        assert!(!incomplete);
        let newest = newest.expect("the read kept that member's newest record");
        // The state a refusal for lack of room leaves, when the record lost was the
        // newest: the mark, the lost record's number, and the record not kept.
        {
            let c = f.members[0].ledger.connection();
            let scope: Vec<u8> = c
                .query_row(
                    "SELECT id FROM tally_session_evidence_scopes WHERE owner=?1",
                    [owner],
                    |r| r.get(0),
                )
                .unwrap();
            c.execute(
                "DELETE FROM peer_sql_charges WHERE id IN
                 (SELECT id FROM tally_session_evidence_heads WHERE scope=?1)",
                [scope.as_slice()],
            )
            .unwrap();
            c.execute(
                "DELETE FROM tally_session_evidence_heads WHERE scope=?1",
                [scope.as_slice()],
            )
            .unwrap();
            c.execute(
                "UPDATE tally_session_evidence_scopes SET incomplete=1 WHERE id=?1",
                [scope.as_slice()],
            )
            .unwrap();
            c.execute(
                "INSERT INTO tally_session_evidence_lost(scope,sequence) VALUES(?1,?2)",
                rusqlite::params![scope.as_slice(), newest as i64],
            )
            .unwrap();
        }
        assert_eq!(history(&f), (true, None));
        // Reads go round the members in turn; within one round this member is read again.
        for _ in 0..policy.roster.len() {
            f.now += 31;
            let (read, _) = peer_read_with_sockets_lost_at(&mut f, 0);
            if read == owner {
                break;
            }
        }
        assert_eq!(history(&f), (false, Some(newest)), "musig={musig}");
        drop(f.members);
        for layout in f.layouts {
            std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
        }
    }
}

#[test]
fn tally_peer_saved_receipt_resumes_before_another_courier_pass() {
    for musig in [false, true] {
        let (mut f, _, _) = ready(musig);
        let m = &mut f.members[0];
        m.tally_test_begin_peer_read(f.now).unwrap();
        let original = m.tally_test_pending_peer().unwrap();
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        assert!(
            !m.tally_peer_receipt_ready(),
            "wire work alone has no receipt priority"
        );
        for _ in 0..20 {
            assert!(m.poll_tally_peer_read(f.now).unwrap());
            if m.tally_peer_storage_deadline().is_some() {
                break;
            }
        }
        assert!(
            m.tally_peer_storage_deadline().is_some(),
            "actual received checkpoint must await storage"
        );
        assert!(
            !m.tally_peer_receipt_ready(),
            "the original storage job is still owed"
        );
        drain_storage(m).unwrap();
        assert!(!m.storage_pending());
        assert!(m.tally_peer_receipt_ready());
        let before = f.history.lock().unwrap().ordinary_steps;
        let turn = m
            .drive_once_until(
                &f.wallet,
                &At,
                f.now,
                crate::elapsed::Deadline::after(Duration::from_secs(2)).unwrap(),
            )
            .unwrap();
        assert_eq!(
            f.history.lock().unwrap().ordinary_steps,
            before,
            "completed peer receipt must resume before another ordinary courier pass"
        );
        assert!(turn.cooperative_yield);
        assert!(
            m.tally_test_pending_peer().is_none(),
            "queued EOSE completes the original read without starting another"
        );
        assert!(m.tally_test_peer_current(original.0));
        drain_storage(m).unwrap();
        assert!(m.ledger.exact_authorization(&f.txid).unwrap().is_none());
        assert!(m
            .ledger
            .fixed_proposer_for_payment(&f.txid, 0)
            .unwrap()
            .is_none());
        assert!(capture.entries().is_empty());
        drop(f.members);
        for layout in f.layouts {
            std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
        }
    }
}

#[test]
fn tally_peer_saved_receipt_priority_preserves_original_fences() {
    for musig in [false, true] {
        for revoked in [false, true] {
            let (mut f, _, _) = ready(musig);
            let m = &mut f.members[0];
            m.tally_test_begin_peer_read(f.now).unwrap();
            let original = m.tally_test_pending_peer().unwrap();
            let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
            for _ in 0..20 {
                assert!(m.poll_tally_peer_read(f.now).unwrap());
                if m.tally_peer_storage_deadline().is_some() {
                    break;
                }
            }
            assert!(m.tally_peer_storage_deadline().is_some());
            drain_storage(m).unwrap();
            assert!(m.tally_peer_receipt_ready());
            f.history.lock().unwrap().synchronous = true;
            assert!(!m.tally_peer_receipt_ready());
            assert!(!m.poll_tally_peer_read(f.now).unwrap());
            assert_eq!(m.tally_test_pending_peer(), Some(original));
            f.history.lock().unwrap().synchronous = false;
            assert!(m.tally_peer_receipt_ready());
            if revoked {
                m.runtime.tally_authority().unwrap().revoke();
            } else {
                m.tally_test_expire_pending_peer();
            }
            assert!(!m.tally_peer_receipt_ready());
            assert!(m.poll_tally_peer_read(f.now).unwrap());
            assert!(!m.tally_peer_receipt_ready());
            assert!(!m.tally_test_peer_current(original.0));
            assert!(m.tally_test_pending_peer().is_none());
            assert!(m.ledger.exact_authorization(&f.txid).unwrap().is_none());
            assert!(m
                .ledger
                .fixed_proposer_for_payment(&f.txid, 0)
                .unwrap()
                .is_none());
            assert!(capture.entries().is_empty());
            drop(f.members);
            for layout in f.layouts {
                std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
            }
        }
    }
}

#[test]
fn tally_peer_poll_preserves_storage_and_chain_fences_both_schemes() {
    for musig in [false, true] {
        let (mut f, review, _) = ready(musig);
        let m = &mut f.members[0];
        let windows = m
            .ledger
            .tally_supply()
            .unwrap()
            .windows
            .keys()
            .copied()
            .collect::<Vec<_>>();
        m.tally_test_begin_peer_read(f.now).unwrap();
        let original = m.tally_test_pending_peer().unwrap();
        m.clear_tally_chain();
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        // A synchronous adapter may wait for frame assembly. The independent
        // public poll must leave it to the ordinary drive path.
        f.history.lock().unwrap().synchronous = true;
        assert!(!m.poll_tally_peer_read(f.now).unwrap());
        assert_eq!(m.tally_test_pending_peer(), Some(original));
        f.history.lock().unwrap().synchronous = false;
        let mut stored = false;
        for _ in 0..100 {
            assert!(m.poll_tally_peer_read(f.now).unwrap());
            if let Some(deadline) = m.tally_peer_storage_deadline() {
                stored = true;
                // Even a ready wire reply cannot skip the queued public write.
                for _ in 0..3 {
                    assert!(!m.poll_tally_peer_read(f.now).unwrap());
                    assert_eq!(m.tally_peer_storage_deadline(), Some(deadline));
                    assert_eq!(m.tally_test_pending_peer(), Some(original));
                    assert!(!m.tally_test_peer_current(original.0));
                }
                drain_storage(m).unwrap();
            }
            if m.tally_test_peer_current(original.0) {
                break;
            }
            assert_eq!(m.tally_test_pending_peer(), Some(original));
        }
        assert!(stored, "real authenticated checkpoint used its storage job");
        assert!(m.tally_test_peer_current(original.0));
        assert!(m.tally_test_pending_peer().is_none());
        for _ in 0..3 {
            assert!(!m.poll_tally_peer_read(f.now).unwrap());
        }
        assert!(m.tally_chain_refresh_needed().unwrap());
        assert!(m.tally_approval_preflight(&f.wallet, &review).is_err());
        assert!(m.ledger.exact_authorization(&f.txid).unwrap().is_none());
        assert!(m
            .ledger
            .fixed_proposer_for_payment(&f.txid, 0)
            .unwrap()
            .is_none());
        assert_eq!(
            m.ledger
                .tally_supply()
                .unwrap()
                .windows
                .keys()
                .copied()
                .collect::<Vec<_>>(),
            windows
        );
        assert!(capture.entries().is_empty());
        drop(f.members);
        for layout in f.layouts {
            std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
        }
    }
}

#[test]
fn tally_peer_poll_refuses_expired_or_revoked_original_both_schemes() {
    for musig in [false, true] {
        for revoked in [false, true] {
            let (mut f, _, _) = ready(musig);
            let m = &mut f.members[0];
            m.tally_test_begin_peer_read(f.now).unwrap();
            let owner = m.tally_test_pending_peer().unwrap().0;
            m.clear_tally_chain();
            if revoked {
                m.runtime.tally_authority().unwrap().revoke();
            } else {
                m.tally_test_expire_pending_peer();
            }
            let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
            assert!(m.poll_tally_peer_read(f.now).unwrap());
            assert!(!m.tally_test_peer_current(owner));
            assert!(m.tally_test_pending_peer().is_none());
            for _ in 0..3 {
                assert!(!m.poll_tally_peer_read(f.now).unwrap());
            }
            assert!(m.ledger.exact_authorization(&f.txid).unwrap().is_none());
            assert!(capture.entries().is_empty());
            drop(f.members);
            for layout in f.layouts {
                std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
            }
        }
    }
}

fn cached_candidates(m: &Member) -> Vec<(u8, [u8; 32], u32)> {
    let state = m.tally.as_ref().unwrap();
    m.ledger
        .tally_peer_supply(&state.policy, &m.stream, 0, state.view.as_ref().unwrap())
        .unwrap()
        .candidates
        .into_iter()
        .map(|(owner, offer, mask)| (owner, offer.header.id().unwrap(), mask))
        .collect()
}

#[test]
fn tally_readiness_expired_peer_read_is_unknown_not_verified_shortage() {
    for musig in [false, true] {
        let (mut f, review, _) = ready(musig);
        let m = &mut f.members[0];
        m.tally_test_expire_discovery(f.txid);
        let inventory = cached_candidates(m);
        assert!(!inventory.is_empty());
        m.tally_test_shorten_peer_read(1, Duration::ZERO);
        sample(m, 150);
        assert!(!m.tally_test_peer_read_state(1).0);
        assert_eq!(
            cached_candidates(m),
            inventory,
            "no offer or negative evidence changed"
        );
        let entries = crate::motion::signing_context::private_entry_observer::Capture::start();
        assert_eq!(
            m.tally_proposal_readiness(&f.wallet, &f.txid).unwrap(),
            Some(R::Checking),
            "expired evidence cannot prove a nonce shortage"
        );
        assert_eq!(
            m.tally_approval_preflight(&f.wallet, &review),
            Err(SpendError::SigningDataNotReady(R::Checking))
        );
        assert_eq!(
            m.commit_approval(&f.wallet, &Chain, &review, f.now),
            Err(SpendError::SigningDataNotReady(R::Checking))
        );
        assert!(m.ledger.exact_authorization(&f.txid).unwrap().is_none());
        assert!(m
            .ledger
            .fixed_proposer_for_payment(&f.txid, 0)
            .unwrap()
            .is_none());
        assert!(entries.entries().is_empty());
        // Independent new advisory reads may recover the original review.
        // They do not revive the expired proofs or save an approval.
        let mut recovered = false;
        for _ in 0..100 {
            f.now += 1;
            tick(m, &f.wallet, &f.history, Some(f.txid), f.now);
            if m.tally_proposal_readiness(&f.wallet, &f.txid).unwrap() == Some(R::Ready) {
                recovered = true;
                break;
            }
        }
        assert!(recovered);
        m.tally_approval_preflight(&f.wallet, &review).unwrap();
        assert!(m.ledger.exact_authorization(&f.txid).unwrap().is_none());
        assert!(entries.entries().is_empty());
        drop(f.members);
        for layout in f.layouts {
            std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
        }
    }
}

#[test]
fn tally_readiness_refreshes_a_live_peer_read_without_renewing_it() {
    for musig in [false, true] {
        let (mut f, review, _) = ready(musig);
        let m = &mut f.members[0];
        m.tally_test_expire_discovery(f.txid);
        assert!(!m.tally_test_peer_refresh_state(1).1);
        let timeout = Duration::from_millis(u64::from(m.tally.as_ref().unwrap().policy.timeout_ms));
        m.tally_test_shorten_peer_read(1, timeout / 4);
        let original_deadline = m.tally_test_peer_refresh_state(1).0.unwrap();
        assert!(m.tally_test_peer_read_state(1).0);
        assert!(m.tally_test_peer_read_state(1).1);
        let inventory = cached_candidates(m);
        let mut refreshing = false;
        for _ in 0..20 {
            f.now += 1;
            tick(m, &f.wallet, &f.history, Some(f.txid), f.now);
            if m.tally_test_peer_refresh_state(1).1 {
                refreshing = true;
                break;
            }
        }
        assert!(
            refreshing,
            "do not wait for the only usable peer read to expire"
        );
        assert_eq!(
            m.tally_test_peer_refresh_state(1).0,
            Some(original_deadline)
        );
        assert!(m.tally_test_peer_read_state(1).0);
        assert_eq!(cached_candidates(m), inventory);
        m.tally_approval_preflight(&f.wallet, &review).unwrap();
        let mut replaced = false;
        for _ in 0..100 {
            f.now += 1;
            tick(m, &f.wallet, &f.history, Some(f.txid), f.now);
            if m.tally_test_peer_refresh_state(1)
                .0
                .is_some_and(|deadline| deadline.expires_at() > original_deadline.expires_at())
            {
                replaced = true;
                break;
            }
        }
        assert!(
            replaced,
            "only a completed new exchange replaces the old proof"
        );
        assert_eq!(cached_candidates(m), inventory);
        assert_eq!(
            m.tally_proposal_readiness(&f.wallet, &f.txid).unwrap(),
            Some(R::Ready)
        );
        assert!(m.ledger.exact_authorization(&f.txid).unwrap().is_none());
        assert!(m
            .ledger
            .fixed_proposer_for_payment(&f.txid, 0)
            .unwrap()
            .is_none());
        drop(f.members);
        for layout in f.layouts {
            std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
        }
    }
}

#[derive(Clone, Copy)]
enum InterruptedEvidence {
    Conflict,
    Burn,
    Retire,
}

fn interrupt_evidence(f: &mut ApprovalFixture, kind: InterruptedEvidence) {
    use crate::store::TallyIntakeExecution;
    use roundtable_core::runtime::projections::State as ProjectionState;
    let policy = f.members[0].ledger.tally_policy().unwrap().unwrap();
    let stream = f.members[0].stream.clone();
    let (_, heads) = f.members[0]
        .ledger
        .tally_session_heads(&policy, &stream, 1)
        .unwrap();
    let mut next = heads
        .iter()
        .max_by_key(|h| h.checkpoint().sequence)
        .unwrap()
        .checkpoint()
        .clone();
    match kind {
        InterruptedEvidence::Conflict => {
            next.runtime = if next.runtime == [55; 32] {
                [56; 32]
            } else {
                [55; 32]
            };
        }
        InterruptedEvidence::Burn | InterruptedEvidence::Retire => {
            next.previous = next.digest().unwrap();
            next.sequence += 1;
            next.timestamp += 1;
            next.delta.clear();
            next.context = [0; 32];
            next.plan = [0; 32];
            if matches!(kind, InterruptedEvidence::Retire) {
                next.windows.clear();
            } else {
                for window in &mut next.windows {
                    window.unavailable =
                        crate::motion::tally_checkpoint::full_mask(window.count).unwrap();
                }
            }
        }
    }
    let owner = &f.members[1];
    let event = crate::envelope::tally::build_original(
        &owner.stream,
        &policy,
        1,
        &owner.seal,
        &owner.publisher,
        &next,
        &mut OsEntropy,
    )
    .unwrap();
    let original = crate::envelope::tally::open_original(
        &event.event,
        &owner.stream,
        &policy,
        1,
        owner.publisher.public(),
        crate::socket::event::Window {
            table_created: owner.identity.table_created,
            backdate_margin: 0,
            now: u64::from(next.timestamp),
        },
    )
    .unwrap();
    let m = &mut f.members[0];
    let old_head = m.ledger.tally_peer_head(&policy, &stream, 1, 0).unwrap();
    assert!(old_head.is_some());
    assert_eq!(
        m.tally_proposal_readiness(&f.wallet, &f.txid).unwrap(),
        Some(R::Ready)
    );
    let intake = m
        .ledger
        .prepare_tally_peer_checkpoint(&policy, &stream, 0, 1, original.seal())
        .unwrap();
    // Real ordered storage execution: the first projection commits, then the
    // originally reserved one-stage capacity refuses the inventory invocation.
    let mut execution = TallyIntakeExecution::test_new(
        m.runtime_scope().unwrap(),
        crate::elapsed::Deadline::after(Duration::from_secs(5)).unwrap(),
        1,
    );
    let receipts = execution.receipts();
    assert_eq!(
        execution
            .run(
                intake,
                &mut m.ledger,
                &TallyIntakeExecution::test_admission()
            )
            .unwrap_err(),
        LedgerError::Capacity
    );
    assert!(
        matches!(receipts.poll(), std::task::Poll::Ready(ref outcomes)
        if outcomes.len() == 1 && outcomes[0].state == ProjectionState::Committed)
    );
    assert_eq!(
        m.ledger.tally_peer_head(&policy, &stream, 1, 0).unwrap(),
        old_head
    );
    let (incomplete, heads) = m.ledger.tally_session_heads(&policy, &stream, 1).unwrap();
    assert!(!incomplete);
    assert_eq!(
        heads.iter().enumerate().any(|(i, h)| heads[i + 1..]
            .iter()
            .any(|other| h.compatible(other) != Ok(true))),
        matches!(kind, InterruptedEvidence::Conflict)
    );
    sample(m, 150);
    assert!(
        m.tally_test_peer_read_state(1).0,
        "the old positive read remains live"
    );
}

fn interrupted_refusal(musig: bool, kind: InterruptedEvidence, expected: R) {
    let (mut f, review, _) = ready(musig);
    interrupt_evidence(&mut f, kind);
    let m = &mut f.members[0];
    let entries = crate::motion::signing_context::private_entry_observer::Capture::start();
    assert_eq!(
        m.tally_proposal_readiness(&f.wallet, &f.txid).unwrap(),
        Some(expected),
        "committed negative evidence must fence the unchanged positive inventory"
    );
    assert!(m.tally_approval_preflight(&f.wallet, &review).is_err());
    assert!(m
        .commit_approval(&f.wallet, &Chain, &review, f.now)
        .is_err());
    assert!(m.ledger.exact_authorization(&f.txid).unwrap().is_none());
    assert!(m
        .ledger
        .fixed_proposer_for_payment(&f.txid, 0)
        .unwrap()
        .is_none());
    restart(m, &f.layouts[0], "interrupted-peer-evidence");
    let policy = m.ledger.tally_policy().unwrap().unwrap();
    sample(m, 150);
    let supply = m
        .ledger
        .tally_peer_supply(
            &policy,
            &m.stream,
            0,
            m.tally.as_ref().unwrap().view.as_ref().unwrap(),
        )
        .unwrap();
    assert!(supply.candidates.is_empty());
    assert_eq!(
        supply.conflicted,
        matches!(kind, InterruptedEvidence::Conflict)
    );
    assert!(m.ledger.exact_authorization(&f.txid).unwrap().is_none());
    assert!(entries.entries().is_empty());
    drop(f.members);
    for layout in f.layouts {
        std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
    }
}

#[test]
fn tally_readiness_interrupted_conflict_frost_refuses_old_positive_inventory() {
    interrupted_refusal(false, InterruptedEvidence::Conflict, R::EvidenceUnavailable);
}
#[test]
fn tally_readiness_interrupted_conflict_musig2_refuses_old_positive_inventory() {
    interrupted_refusal(true, InterruptedEvidence::Conflict, R::EvidenceUnavailable);
}
#[test]
fn tally_readiness_interrupted_burn_and_retirement_refuse_both_schemes() {
    for musig in [false, true] {
        for kind in [InterruptedEvidence::Burn, InterruptedEvidence::Retire] {
            interrupted_refusal(musig, kind, R::InsufficientSupply);
        }
    }
}
#[test]
fn tally_readiness_interrupted_conflict_keeps_healthy_frost_selection() {
    let (mut f, review, _) = ready_count(false, 3);
    interrupt_evidence(&mut f, InterruptedEvidence::Conflict);
    let m = &mut f.members[0];
    assert_eq!(
        m.tally_proposal_readiness(&f.wallet, &f.txid).unwrap(),
        Some(R::Ready)
    );
    let stored = m.ledger.motion(&f.txid).unwrap().unwrap();
    let context = m.fixed_context(&f.wallet, &stored.psbt, 0).unwrap();
    let plan = crate::motion::sign_protocol::Manifest::decode(
        &m.tally_select_proposer_plan(&context, &stored)
            .unwrap()
            .encode()
            .unwrap(),
    )
    .unwrap();
    assert!(!plan.offers.is_empty());
    assert!(plan.offers.iter().all(|o| matches!(o,
        crate::motion::sign_protocol::ManifestOffer::Tally(o) if o.header.owner == 2)));
    let entries = crate::motion::signing_context::private_entry_observer::Capture::start();
    m.tally_approval_preflight(&f.wallet, &review).unwrap();
    m.commit_approval(&f.wallet, &Chain, &review, f.now)
        .unwrap();
    drain_storage(m).unwrap();
    let bound = m
        .ledger
        .fixed_proposer_for_payment(&f.txid, 0)
        .unwrap()
        .unwrap();
    assert_eq!(
        m.ledger.fixed_read(&bound.plan).unwrap(),
        plan.encode().unwrap()
    );
    assert!(entries.entries().is_empty());
    drop(f.members);
    for layout in f.layouts {
        std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
    }
}

fn refill_owner(
    members: &mut [Member],
    wallet: &Wallet,
    history: &Arc<Mutex<History>>,
    now: &mut u64,
) -> crate::envelope::tally::Original {
    let policy = members[0].ledger.tally_policy().unwrap().unwrap();
    let old_windows = members[1]
        .ledger
        .tally_supply()
        .unwrap()
        .windows
        .values()
        .filter(|w| w.activated.is_some() && !w.retired)
        .count();
    assert!(
        old_windows < 3,
        "fixture must leave room for an ordinary refill"
    );
    let mut refilled = false;
    for _ in 0..100 {
        *now += 1;
        tick(&mut members[1], wallet, history, None, *now);
        let count = members[1]
            .ledger
            .tally_supply()
            .unwrap()
            .windows
            .values()
            .filter(|w| w.activated.is_some() && !w.retired)
            .count();
        if count > old_windows {
            refilled = true;
            break;
        }
    }
    assert!(refilled);
    let owner = &members[1];
    let slot = owner
        .ledger
        .tally_checkpoint_slot((policy.id().unwrap(), policy.roster[1].0))
        .unwrap();
    let head = slot.latest().unwrap().unwrap();
    crate::envelope::tally::open_original(
        &owner.ledger.tally_checkpoint_event(head).unwrap(),
        &owner.stream,
        &policy,
        1,
        owner.publisher.public(),
        crate::socket::event::Window {
            table_created: owner.identity.table_created,
            backdate_margin: 0,
            now: *now,
        },
    )
    .unwrap()
}

#[test]
fn tally_readiness_selection_refill_preserves_live_read_and_plan_both_schemes() {
    for musig in [false, true] {
        for after_approval in [false, true] {
            let (fixture, review, original_plan) = ready(musig);
            let ApprovalFixture {
                mut members,
                layouts,
                wallet,
                history,
                txid,
                mut now,
            } = fixture;
            let policy = members[0].ledger.tally_policy().unwrap().unwrap();
            let stored = members[0].ledger.motion(&txid).unwrap().unwrap();
            let context = members[0].fixed_context(&wallet, &stored.psbt, 0).unwrap();
            let pending_manifest = if after_approval {
                members[0]
                    .commit_approval(&wallet, &Chain, &review, now)
                    .unwrap();
                drain_storage(&mut members[0]).unwrap();
                for _ in 0..100 {
                    now += 1;
                    tick(&mut members[0], &wallet, &history, Some(txid), now);
                    if proposer_delivered(&members[0], &txid) {
                        break;
                    }
                }
                assert!(proposer_delivered(&members[0], &txid));
                let bound = members[0]
                    .ledger
                    .fixed_proposer_for_payment(&txid, 0)
                    .unwrap()
                    .unwrap();
                Some(
                    members[0]
                        .ledger
                        .fixed_read(bound.manifest.as_ref().unwrap())
                        .unwrap(),
                )
            } else {
                None
            };
            let original = refill_owner(&mut members, &wallet, &history, &mut now);
            let m = &mut members[0];
            let stream = m.stream.clone();
            // Adopt the owner's real committed, authenticated successor without
            // replacing the proposer's live discovery read with another request.
            m.ledger
                .tally_peer_original(&policy, &stream, 0, &original)
                .unwrap();
            sample(m, 150);
            if !after_approval {
                let (live, matches_head, elapsed) = m.tally_test_peer_read_state(1);
                assert!(elapsed < Duration::from_millis(u64::from(policy.timeout_ms)));
                assert!(live);
                assert!(!matches_head);
            }
            let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
            assert_eq!(m.tally_proposal_readiness(&wallet, &txid).unwrap(), Some(R::Ready),
            "unrelated refill must not hide the unchanged window covered by the original live read");
            assert_eq!(
                m.tally_select_proposer_plan(&context, &stored)
                    .unwrap()
                    .encode()
                    .unwrap(),
                original_plan
            );
            m.tally_approval_preflight(&wallet, &review).unwrap();
            assert_eq!(
                m.ledger.exact_authorization(&txid).unwrap().is_some(),
                after_approval
            );
            assert!(capture.entries().is_empty());
            if !after_approval {
                m.commit_approval(&wallet, &Chain, &review, now).unwrap();
                drain_storage(m).unwrap();
            }
            let bound = m
                .ledger
                .fixed_proposer_for_payment(&txid, 0)
                .unwrap()
                .unwrap();
            assert_eq!(m.ledger.fixed_read(&bound.plan).unwrap(), original_plan);
            if let Some(manifest) = pending_manifest {
                assert_eq!(
                    m.ledger
                        .fixed_read(bound.manifest.as_ref().unwrap())
                        .unwrap(),
                    manifest
                );
                let status = m.tally_payment_status(&wallet, &txid).unwrap().unwrap();
                assert!(status.approved && !status.completion_known);
                assert_eq!(
                    status.signatures, 1,
                    "refill cannot count as a contribution"
                );
                assert_ne!(status.work, crate::table::member::TallyWorkState::Blocked);
            }
            for _ in 0..100 {
                now += 1;
                tick(&mut members[0], &wallet, &history, Some(txid), now);
                if proposer_delivered(&members[0], &txid) {
                    break;
                }
            }
            assert!(proposer_delivered(&members[0], &txid));
            // The proposer leaves. Bob still signs using the original preprocessed
            // window even though his ordinary refill advanced the checkpoint.
            for _ in 0..60 {
                now += 1;
                tick(&mut members[1], &wallet, &history, Some(txid), now);
                if members[1].ledger.motion(&txid).unwrap().is_some() {
                    break;
                }
            }
            let review = members[1].review_motion(&wallet, &txid).unwrap();
            members[1]
                .commit_approval(&wallet, &Chain, &review, now)
                .unwrap();
            for _ in 0..100 {
                now += 1;
                tick(&mut members[1], &wallet, &history, Some(txid), now);
                if members[1]
                    .ledger
                    .fixed_payment(&txid)
                    .unwrap()
                    .is_some_and(|p| p.completion.is_some())
                {
                    break;
                }
            }
            assert!(members[1]
                .ledger
                .fixed_payment(&txid)
                .unwrap()
                .unwrap()
                .completion
                .is_some());
            assert_eq!(
                members[0].ledger.fixed_read(&bound.plan).unwrap(),
                original_plan
            );
            drop(members);
            for layout in layouts {
                std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
            }
        }
    }
}

#[test]
fn tally_readiness_selection_retirement_requires_a_read_covering_replacement_both_schemes() {
    for musig in [false, true] {
        let (mut f, review, original_plan) = ready(musig);
        let policy = f.members[0].ledger.tally_policy().unwrap().unwrap();
        let original = refill_owner(&mut f.members, &f.wallet, &f.history, &mut f.now);
        let stream = f.members[0].stream.clone();
        f.members[0]
            .ledger
            .tally_peer_original(&policy, &stream, 0, &original)
            .unwrap();
        let plan = crate::motion::sign_protocol::Manifest::decode(&original_plan).unwrap();
        let old = plan
            .offers
            .iter()
            .find_map(|o| match o {
                crate::motion::sign_protocol::ManifestOffer::Tally(o) if o.header.owner == 1 => {
                    Some(o.header.id().unwrap())
                }
                _ => None,
            })
            .unwrap();
        let marker = crate::table::nonce_marker::installed().unwrap();
        let runtime = crate::table::tally_supply::Owner::new(&mut OsEntropy).unwrap();
        let owner = &mut f.members[1];
        runtime
            .retire(&mut owner.ledger, marker.as_ref(), old)
            .unwrap();
        f.now += 2;
        let cp = runtime
            .next_checkpoint(&owner.ledger, &policy, 1, &[], f.now as u32, &mut OsEntropy)
            .unwrap();
        let event = crate::envelope::tally::build_original(
            &owner.stream,
            &policy,
            1,
            &owner.seal,
            &owner.publisher,
            &cp,
            &mut OsEntropy,
        )
        .unwrap();
        let original = crate::envelope::tally::open_original(
            &event.event,
            &owner.stream,
            &policy,
            1,
            owner.publisher.public(),
            crate::socket::event::Window {
                table_created: owner.identity.table_created,
                backdate_margin: 0,
                now: f.now,
            },
        )
        .unwrap();
        owner.ledger.prepare_tally_checkpoint(&original).unwrap();
        owner
            .ledger
            .record_tally_confirmation((policy.id().unwrap(), policy.roster[1].0), original.id())
            .unwrap();
        let replacements = owner
            .ledger
            .tally_supply()
            .unwrap()
            .windows
            .values()
            .filter(|w| w.activated.is_some() && !w.retired)
            .map(|w| w.offer.clone())
            .collect::<Vec<_>>();
        assert!(!replacements.is_empty());
        let m = &mut f.members[0];
        m.ledger
            .tally_peer_original(&policy, &stream, 0, &original)
            .unwrap();
        for offer in replacements {
            m.ledger
                .tally_peer_offer(&policy, &stream, 0, &offer)
                .unwrap();
        }
        sample(m, 150);
        let (live, matches_head, elapsed) = m.tally_test_peer_read_state(1);
        assert!(live && !matches_head);
        assert!(elapsed < Duration::from_millis(u64::from(policy.timeout_ms)));
        let candidates = m
            .ledger
            .tally_peer_candidates(
                &policy,
                &stream,
                0,
                m.tally.as_ref().unwrap().view.as_ref().unwrap(),
            )
            .unwrap();
        assert!(
            !candidates.is_empty(),
            "replacement supply must be present but not freshly read"
        );
        assert!(candidates
            .iter()
            .all(|(_, offer, _)| offer.header.id().unwrap() != old));
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        assert_eq!(
            m.tally_proposal_readiness(&f.wallet, &f.txid).unwrap(),
            Some(R::Checking)
        );
        assert_eq!(
            m.tally_approval_preflight(&f.wallet, &review),
            Err(SpendError::SigningDataNotReady(R::Checking))
        );
        assert_eq!(
            m.commit_approval(&f.wallet, &Chain, &review, f.now),
            Err(SpendError::SigningDataNotReady(R::Checking))
        );
        assert!(m.ledger.exact_authorization(&f.txid).unwrap().is_none());
        assert!(m
            .ledger
            .fixed_proposer_for_payment(&f.txid, 0)
            .unwrap()
            .is_none());
        assert!(capture.entries().is_empty());
        // A real discovery exchange must cover the successor before it can
        // select replacement nonces. Merely observing an offer is insufficient.
        let encoded: Value = serde_json::from_slice(&event.event).unwrap();
        f.history
            .lock()
            .unwrap()
            .events
            .insert(encoded["id"].as_str().unwrap().into(), encoded);
        let mut ready = false;
        for _ in 0..100 {
            f.now += 1;
            tick(
                &mut f.members[0],
                &f.wallet,
                &f.history,
                Some(f.txid),
                f.now,
            );
            if f.members[0]
                .tally_proposal_readiness(&f.wallet, &f.txid)
                .unwrap()
                == Some(R::Ready)
            {
                ready = true;
                break;
            }
        }
        assert!(
            ready,
            "replacement should become usable after fresh discovery"
        );
        let m = &mut f.members[0];
        assert!(m.tally_test_peer_read_state(1).1);
        let stored = m.ledger.motion(&f.txid).unwrap().unwrap();
        let context = m.fixed_context(&f.wallet, &stored.psbt, 0).unwrap();
        let replacement = m
            .tally_select_proposer_plan(&context, &stored)
            .unwrap()
            .encode()
            .unwrap();
        assert_ne!(replacement, original_plan);
        let plan = crate::motion::sign_protocol::Manifest::decode(&replacement).unwrap();
        assert!(plan.offers.iter().all(|o| match o {
            crate::motion::sign_protocol::ManifestOffer::Tally(o) => o.header.id().unwrap() != old,
            _ => false,
        }));
        assert!(m.ledger.exact_authorization(&f.txid).unwrap().is_none());
        assert!(capture.entries().is_empty());
        drop(f.members);
        for layout in f.layouts {
            std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
        }
    }
}

#[test]
fn tally_readiness_expired_local_refill_keeps_independent_peer_proof_both_schemes() {
    use crate::store::orderings::nonce_domain_read::Reader as DomainReader;
    struct Clocked(crate::runtime::SharedClock);
    impl Reader for Clocked {
        fn network(&self) -> crate::Network {
            crate::Network::Regtest
        }
        fn clock(&self) -> Option<crate::runtime::SharedClock> {
            Some(self.0.clone())
        }
        fn tip(&mut self) -> Result<Tip, tally_chain::Error> {
            ChainReader(150).tip()
        }
        fn block_hash(&mut self, height: u32) -> Result<bitcoin::BlockHash, tally_chain::Error> {
            ChainReader(150).block_hash(height)
        }
    }
    for (musig, current_view) in [false, true].into_iter().flat_map(|musig| {
        [0, 1, 2]
            .into_iter()
            .map(move |current_view| (musig, current_view))
    }) {
        let (mut f, _review, original_plan) = ready(musig);
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let clock = crate::runtime::SharedClock::new().unwrap();
        let (reader, observed, release) = DomainReader::gated();
        f.members[0].tally_test_supply_reader(true, reader);
        let end = Instant::now() + Duration::from_secs(10);
        loop {
            let member = &mut f.members[0];
            if member.poll_tally_storage_completion().unwrap() {
                let heights = member.tally_chain_heights().unwrap().unwrap();
                let view = View::acquire(
                    &mut Clocked(clock.clone()),
                    &crate::Network::Regtest.negotiation_chain(),
                    &heights,
                    crate::elapsed::Deadline::after(Duration::from_secs(2)).unwrap(),
                )
                .unwrap();
                member.observe_tally_chain(view).unwrap();
                member.tally_prime_supply(f.now, None).unwrap();
            }
            if observed.try_recv().is_ok() {
                break;
            }
            assert!(
                Instant::now() < end,
                "refill generation read was not reached: {}",
                f.members[0].tally_test_diagnostics().unwrap()
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        let member = &mut f.members[0];
        release.send(()).unwrap();
        drain_storage(member).unwrap();
        assert_eq!(
            member.tally_proposal_readiness(&f.wallet, &f.txid).unwrap(),
            Some(R::Ready)
        );
        let peer_before = member.tally_test_peer_read_state(1);
        assert!(peer_before.0, "original peer proof is independently live");
        clock.advance_for_test(Duration::from_secs(3)); // expire only this observation clock
        match current_view {
            0 => sample(member, 150), // distinct current view; captured facts stay expired
            1 => {}                   // current view expired with the refill's clock
            2 => member.tally.as_mut().unwrap().view = None,
            _ => unreachable!(),
        }
        let allocations = member.ledger.nonce_windows().unwrap();
        let supply = member.ledger.tally_supply().unwrap();
        let journal = std::fs::read(&f.layouts[0].log).unwrap();
        assert!(member.tally.as_ref().unwrap().supply_read_pending());
        assert!(member.tally_test_peer_read_state(1).0);
        assert!(
            matches!(
                member.tally_prime_supply(f.now, None),
                Err(SpendError::StaleChain)
            ),
            "the expired allocation must not derive nonces under the fresh view"
        );
        assert_eq!(member.ledger.nonce_windows().unwrap(), allocations);
        assert_eq!(member.ledger.tally_supply().unwrap(), supply);
        assert_eq!(std::fs::read(&f.layouts[0].log).unwrap(), journal);
        assert!(capture.entries().is_empty());
        assert!(!member.tally.as_ref().unwrap().supply_local_pending());
        if current_view != 0 {
            assert!(
                member.tally.as_ref().unwrap().view.is_none(),
                "global chain loss still disconnects"
            );
            assert_ne!(
                member.tally_proposal_readiness(&f.wallet, &f.txid).unwrap(),
                Some(R::Ready)
            );
            continue;
        }
        assert_eq!(
            member.tally_proposal_readiness(&f.wallet, &f.txid).unwrap(),
            Some(R::Ready),
            "only the unrelated refill expired; live payment discovery must survive"
        );
        let peer_after = member.tally_test_peer_read_state(1);
        assert!(peer_after.0);
        assert!(
            peer_after.2 >= peer_before.2,
            "the discovery deadline must not be restarted"
        );
        let stored = member.ledger.motion(&f.txid).unwrap().unwrap();
        let context = member.fixed_context(&f.wallet, &stored.psbt, 0).unwrap();
        assert_eq!(
            member
                .tally_select_proposer_plan(&context, &stored)
                .unwrap()
                .encode()
                .unwrap(),
            original_plan
        );
    }
}

#[test]
fn tally_peer_read_token_cannot_follow_completion_replacement_or_another_member() {
    for musig in [false, true] {
        let (mut f, _, _) = ready(musig);
        let private = crate::motion::signing_context::private_entry_observer::Capture::start();
        f.members[0].tally_test_begin_peer_read(f.now).unwrap();
        let original = f.members[0].tally_peer_read_token().unwrap();
        let id = f.members[0].tally_test_pending_peer().unwrap();
        // A separate Member has no ownership of this read even if the seat or
        // original timestamp happens to agree.
        f.members[1].tally_test_begin_peer_read(f.now).unwrap();
        let other = f.members[1].tally_test_pending_peer().unwrap();
        assert!(!f.members[1]
            .poll_tally_peer_read_exact(&original, f.now)
            .unwrap());
        assert_eq!(f.members[1].tally_test_pending_peer(), Some(other));
        assert_eq!(f.members[0].tally_test_pending_peer(), Some(id));
        for _ in 0..20 {
            if !f.members[0]
                .poll_tally_peer_read_exact(&original, f.now)
                .unwrap()
            {
                break;
            }
            drain_storage(&mut f.members[0]).unwrap();
        }
        assert!(f.members[0].tally_test_peer_current(id.0));
        assert!(f.members[0].tally_test_pending_peer().is_none());
        assert!(!f.members[0]
            .poll_tally_peer_read_exact(&original, f.now)
            .unwrap());
        f.members[0].tally_test_begin_peer_read(f.now).unwrap();
        let replacement = f.members[0].tally_test_pending_peer().unwrap();
        assert!(!f.members[0]
            .poll_tally_peer_read_exact(&original, f.now)
            .unwrap());
        assert_eq!(f.members[0].tally_test_pending_peer(), Some(replacement));
        assert!(f.members[0]
            .ledger
            .exact_authorization(&f.txid)
            .unwrap()
            .is_none());
        assert!(f.members[0]
            .ledger
            .fixed_proposer_for_payment(&f.txid, 0)
            .unwrap()
            .is_none());
        assert!(private.entries().is_empty());
        drop(f.members);
        for layout in f.layouts {
            std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
        }
    }
}

#[test]
fn tally_peer_read_token_does_not_bypass_storage_expiry_or_revocation() {
    for musig in [false, true] {
        for revoked in [false, true] {
            let (mut f, _, _) = ready(musig);
            let m = &mut f.members[0];
            m.tally_test_begin_peer_read(f.now).unwrap();
            let original = m.tally_peer_read_token().unwrap();
            let id = m.tally_test_pending_peer().unwrap();
            for _ in 0..20 {
                assert!(m.poll_tally_peer_read_exact(&original, f.now).unwrap());
                if m.tally_peer_storage_deadline().is_some() {
                    break;
                }
            }
            assert!(m.tally_peer_storage_deadline().is_some());
            assert!(!m.poll_tally_peer_read_exact(&original, f.now).unwrap());
            assert_eq!(m.tally_test_pending_peer(), Some(id));
            drain_storage(m).unwrap();
            if revoked {
                m.runtime.tally_authority().unwrap().revoke();
            } else {
                m.tally_test_expire_pending_peer();
            }
            assert!(m.poll_tally_peer_read_exact(&original, f.now).unwrap());
            assert!(!m.tally_test_peer_current(id.0));
            assert!(m.tally_test_pending_peer().is_none());
            assert!(!m.poll_tally_peer_read_exact(&original, f.now).unwrap());
            assert!(m.ledger.exact_authorization(&f.txid).unwrap().is_none());
            drop(f.members);
            for layout in f.layouts {
                std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
            }
        }
    }
}

#[path = "tally_readiness_poll_tests.rs"]
mod poll_tests;
