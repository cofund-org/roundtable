//! Actual Member receive tails, original executor retention and ordinary wraps.
use super::*;
use crate::store::TallyIntakeExecution;
use roundtable_core::runtime::projections::State as ProjectionState;
use std::task::Poll;

fn member_notice_worker_case(stop: bool, lost: bool, cleanup: bool) {
    let (mut members, layouts, wallet, _) = setup_mode(true);
    let history = Arc::new(Mutex::new(History::default()));
    attach(&mut members, &history);
    let member = &mut members[1];
    let until = crate::elapsed::Deadline::after(Duration::from_secs(10)).unwrap();
    let id = loop {
        sample(member, 150);
        member.prime_test_supply(NOW).unwrap();
        if let Some((id, _)) = member
            .ledger
            .tally_supply()
            .unwrap()
            .windows
            .iter()
            .find(|(_, w)| w.activated.is_some())
        {
            break *id;
        }
        assert!(until.remaining().is_ok());
    };
    let policy = member.ledger.tally_policy().unwrap().unwrap();
    let marker = crate::table::nonce_marker::installed().unwrap();
    let owner = crate::table::tally_supply::Owner::new(&mut OsEntropy).unwrap();
    owner
        .retire(&mut member.ledger, marker.as_ref(), id)
        .unwrap();
    let cp = owner
        .next_checkpoint(
            &member.ledger,
            &policy,
            1,
            &[],
            (NOW + 1) as u32,
            &mut OsEntropy,
        )
        .unwrap();
    let minted = crate::envelope::tally::build_original(
        &member.stream,
        &policy,
        1,
        &member.seal,
        &member.publisher,
        &cp,
        &mut OsEntropy,
    )
    .unwrap();
    let original = crate::envelope::tally::open_original(
        &minted.event,
        &member.stream,
        &policy,
        1,
        member.publisher.public(),
        crate::socket::event::Window {
            table_created: 1,
            backdate_margin: 0,
            now: NOW + 1,
        },
    )
    .unwrap();
    member.ledger.prepare_tally_checkpoint(&original).unwrap();
    member
        .ledger
        .record_tally_confirmation((policy.id().unwrap(), policy.roster[1].0), original.id())
        .unwrap();
    owner
        .cleanup_retired(&mut member.ledger, marker.as_ref(), &policy, 1)
        .unwrap();
    member.clear_tally_chain();
    member.set_transport_authority(Authority::default());
    if cleanup {
        for seed in [80u8, 90] {
            member.ledger.connection().execute("INSERT INTO tally_notice_events(slot,checkpoint,event,body,relay_hash,accepted) VALUES(?1,?2,?3,?4,?5,0)",rusqlite::params![[seed;32].as_slice(),[seed+1;32].as_slice(),[seed+2;32].as_slice(),b"orphan".as_slice(),[77u8;32].as_slice()]).unwrap();
            member.ledger.connection().execute("INSERT INTO outbox(event_id,event_json,relay_list_hash,size_class,created_at) VALUES(?1,?2,?3,6,100)",rusqlite::params![[seed+2;32].as_slice(),b"orphan".as_slice(),[77u8;32].as_slice()]).unwrap();
        }
    }
    let generation = member.ledger.nonce_windows().unwrap().last_generation;
    let published = member.courier.publication_events();
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let end = crate::elapsed::Deadline::after(Duration::from_secs(5)).unwrap();
    let progress = crate::socket::courier::Progress {
        observed_at: NOW + 1,
        ..Default::default()
    };
    member
        .queue_tally_receive_for_test(progress, NOW + 1, end)
        .unwrap();
    let mut execution = TallyIntakeExecution::test_new(
        member.runtime_scope().unwrap(),
        end,
        TallyIntakeExecution::MAX_RECEIVE_STAGES,
    );
    let operation = execution.operation();
    let receipts = execution.receipts();
    let stopper = receipts.clone();
    execution.test_hook(move |after| {
        if after {
            if stop {
                stopper.stop();
            }
            if lost {
                panic!("lost real Member notice result");
            }
        }
    });
    member.retain_tally_receive_execution(&execution).unwrap();
    let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        member.run_tally_receive(&wallet, execution, &TallyIntakeExecution::test_admission())
    }));
    assert_eq!(ran.is_err(), lost);
    assert!(
        member.storage_pending(),
        "original turn result still needs adoption"
    );
    let result = member.take_tally_receive_result().unwrap();
    if stop {
        assert!(matches!(
            result,
            Err(DriveError::Ledger(LedgerError::StaleProposal))
        ));
    } else if lost {
        assert!(matches!(
            result,
            Err(DriveError::Ledger(LedgerError::ReopenRequired))
        ));
    } else {
        result.unwrap();
    }
    let Poll::Ready(facts) = receipts.poll() else {
        panic!("worker finished")
    };
    assert_eq!(
        facts.len(),
        1,
        "queue must use the receive executor, not a fixture fallback"
    );
    assert_eq!(facts[0].key.operation(), operation);
    assert_eq!(
        facts[0].state,
        if lost {
            ProjectionState::Indeterminate
        } else {
            ProjectionState::Committed
        }
    );
    assert!(capture.entries().is_empty());
    if stop || lost {
        assert_eq!(
            member.courier.publication_events(),
            published,
            "late/uncertain durable rows cannot publish"
        );
    }
    if lost {
        let mut retired = members.remove(1).retire_tally_completion().unwrap();
        assert_eq!(
            retired.poll(),
            crate::table::member::TallyRetirementStatus::ReopenRequired
        );
        assert!(retired.has_public_result());
        let mut reopened = members.remove(0);
        reopened.ledger = Ledger::open(&layouts[1], &mut OsEntropy).unwrap();
        let before = reopened.ledger.barriers().count();
        retired.reconcile(&mut reopened).unwrap();
        assert_eq!(before, reopened.ledger.barriers().count());
        assert!(receipts.accounted());
        assert_eq!(reopened.ledger.owed_tally_notices().unwrap().len(), 2);
    } else {
        assert_eq!(
            member.ledger.nonce_windows().unwrap().last_generation,
            generation
        );
        let owed = member.ledger.owed_tally_notices().unwrap();
        assert_eq!(owed.len(), if cleanup { 1 } else { 2 });
        if cleanup {
            assert_eq!(
                member.courier.publication_events(),
                published,
                "cleanup must not queue or publish"
            );
            assert_eq!(member.ledger.tally_supply().unwrap().notices.len(), 1);
            assert!(
                member.ledger.next_tally_notice_cleanup().unwrap().is_some(),
                "one unit leaves the other orphan for another turn"
            );
        }
        if !stop && !cleanup {
            assert!(owed
                .iter()
                .all(|row| member.courier.publication_events().contains(&row.event_id)));
        }
        assert!(receipts.accounted());
    }
}
#[test]
fn tally_notice_worker_member_uses_original_receive_receipts_without_chain_or_private_work() {
    member_notice_worker_case(false, false, false);
}
#[test]
fn tally_notice_worker_member_stops_after_durable_queue_before_publication_or_signing() {
    member_notice_worker_case(true, false, false);
}
#[test]
fn tally_notice_worker_member_retirement_recovers_unknown_queue_without_replay() {
    member_notice_worker_case(false, true, false);
}

#[test]
fn tally_notice_cleanup_member_retains_one_original_receipt_and_leaves_the_remaining_work() {
    member_notice_worker_case(false, false, true);
}
