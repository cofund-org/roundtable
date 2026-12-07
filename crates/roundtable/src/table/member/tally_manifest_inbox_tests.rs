//! Retained proof work through the real Member inbox, with authentic originals.
use super::*;
use crate::motion::sign_protocol::{Fragment, Manifest};

struct Pending {
    f: ApprovalFixture,
    slot: [u8; 32],
    public_steps: usize,
    id: [u8; 32],
}
fn fixture(musig: bool, corrupt: bool) -> Pending {
    let mut f = approval_fixture_from_setup(
        if musig {
            setup_profile(3, 3, true)
        } else {
            setup_quorum(3, 5)
        },
        None,
    );
    let original = f.members[1]
        .fixed_held_session(&f.wallet, &f.txid)
        .unwrap()
        .unwrap();
    let mut manifest = original.manifest().clone();
    let public_steps = manifest.offers.len()
        + manifest
            .groups
            .iter()
            .map(|g| g.inputs.len())
            .sum::<usize>();
    if corrupt {
        manifest
            .groups
            .last_mut()
            .unwrap()
            .inputs
            .last_mut()
            .unwrap()
            .proposer_partial = [255; 32];
    }
    let id = manifest.id().unwrap();
    let events = Fragment::split(0, &manifest.encode().unwrap())
        .unwrap()
        .into_iter()
        .map(|part| proposer_sealed(&mut f.members[0], f.txid, part.encode().unwrap()))
        .collect::<Vec<_>>();
    assert!(f.members[2].ledger.motion(&f.txid).unwrap().is_none());
    let turn = absorb_at(&mut f.members[2], &f.wallet, &events, f.now, None);
    assert_eq!(turn.refused, Default::default());
    // The fair inbox exposes only the oldest ready object per author. Drain
    // prior public offers as the normal receive tail does before selecting the
    // manifest under test; bypassing those offers is not a production shortcut.
    let mut after = 19;
    for _ in 0..100 {
        match f.members[2].fixed_promote_ready_offers(after).unwrap() {
            Some(author) => after = author,
            None => break,
        }
    }
    let slot = f.members[2]
        .ledger
        .fixed_ready_objects(19, 20)
        .unwrap()
        .into_iter()
        .find(|slot| f.members[2].ledger.fixed_read_object(*slot).unwrap().kind == 2)
        .unwrap();
    assert_eq!(
        Manifest::decode(&f.members[2].ledger.fixed_read_object(slot).unwrap().body)
            .unwrap()
            .id()
            .unwrap(),
        id
    );
    Pending {
        f,
        slot,
        public_steps,
        id,
    }
}
fn unaccepted(p: &Pending) {
    let m = &p.f.members[2];
    assert!(m.ledger.motion(&p.f.txid).unwrap().is_none());
    assert!(m
        .ledger
        .fixed_session_manifest(&p.f.txid, 0)
        .unwrap()
        .is_none());
    assert!(m.ledger.exact_authorization(&p.f.txid).unwrap().is_none());
}
fn finish(p: &mut Pending) {
    let m = &mut p.f.members[2];
    for _ in 0..p.public_steps + 2 {
        assert!(!m.fixed_progress_inbox(&p.f.wallet, p.f.now).unwrap());
        assert!(m.fixed_inbox_check.is_some());
        assert!(m.ledger.signing_reduction_pending(&p.f.txid).unwrap());
        assert!(m.ledger.motion(&p.f.txid).unwrap().is_none());
    }
    assert!(m.fixed_progress_inbox(&p.f.wallet, p.f.now).unwrap());
    assert!(m.fixed_inbox_check.is_none());
    drain_storage(m).unwrap();
    assert!(m.ledger.motion(&p.f.txid).unwrap().is_some());
    assert!(!m.ledger.signing_reduction_pending(&p.f.txid).unwrap());
    assert_eq!(
        m.fixed_held_session(&p.f.wallet, &p.f.txid)
            .unwrap()
            .unwrap()
            .id(),
        p.id
    );
    assert!(m.ledger.exact_authorization(&p.f.txid).unwrap().is_none());
}
fn cleanup(p: Pending) {
    drop(p.f.members);
    for layout in p.f.layouts {
        std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
    }
}

#[test]
fn tally_manifest_inbox_yields_until_complete_without_authority_both_schemes() {
    for musig in [false, true] {
        let mut p = fixture(musig, false);
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let journal = p.f.members[2].ledger.fixed_test_journal().fixed_acts;
        unaccepted(&p);
        finish(&mut p);
        assert_eq!(
            p.f.members[2].ledger.fixed_test_journal().fixed_acts,
            journal
        );
        assert!(capture.entries().is_empty());
        cleanup(p);
    }
}

#[test]
fn tally_manifest_inbox_rechecks_wallet_after_last_component_both_schemes() {
    for musig in [false, true] {
        let mut p = fixture(musig, false);
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        for _ in 0..p.public_steps + 2 {
            assert!(!p.f.members[2]
                .fixed_progress_inbox(&p.f.wallet, p.f.now)
                .unwrap());
        }
        // A complete public proof cannot replace a current local coin lookup.
        assert!(p.f.members[2]
            .fixed_progress_inbox(&CrashWallet(vec![]), p.f.now)
            .unwrap());
        assert!(p.f.members[2].fixed_inbox_check.is_none());
        unaccepted(&p);
        assert!(p.f.members[2]
            .ledger
            .signing_reduction_pending(&p.f.txid)
            .unwrap());
        finish(&mut p);
        assert!(capture.entries().is_empty());
        cleanup(p);
    }
}

#[test]
fn tally_manifest_inbox_changed_original_and_missing_source_end_owner() {
    for missing in [false, true] {
        let mut p = fixture(true, false);
        assert!(!p.f.members[2]
            .fixed_progress_inbox(&p.f.wallet, p.f.now)
            .unwrap());
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let db = p.f.members[2].ledger.connection();
        if missing {
            db.execute(
                "DELETE FROM fixed_inbox_parts WHERE slot=?1",
                [p.slot.as_slice()],
            )
            .unwrap();
        } else {
            let mut seal = p.f.members[2]
                .ledger
                .fixed_read_object(p.slot)
                .unwrap()
                .originals[0]
                .clone();
            seal[0] ^= 1;
            db.execute(
                "UPDATE fixed_inbox_parts SET seal=?2 WHERE slot=?1 AND part=0",
                rusqlite::params![p.slot.as_slice(), seal],
            )
            .unwrap();
        }
        let result = p.f.members[2].fixed_progress_inbox(&p.f.wallet, p.f.now);
        if missing {
            assert!(result.unwrap());
        } else {
            assert!(matches!(
                result,
                Err(SpendError::Store(LedgerError::ContextMismatch))
            ));
        }
        assert!(p.f.members[2].fixed_inbox_check.is_none());
        unaccepted(&p);
        assert!(capture.entries().is_empty());
        cleanup(p);
    }
}

#[test]
fn tally_manifest_inbox_abandoned_or_invalid_work_cannot_admit_a_prefix() {
    for corrupt in [false, true] {
        let mut p = fixture(false, corrupt);
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        assert!(!p.f.members[2]
            .fixed_progress_inbox(&p.f.wallet, p.f.now)
            .unwrap());
        assert!(!p.f.members[2]
            .fixed_progress_inbox(&p.f.wallet, p.f.now)
            .unwrap());
        if !corrupt {
            drop(p.f.members[2].fixed_inbox_check.take());
            unaccepted(&p);
            finish(&mut p);
        } else {
            for _ in 0..p.public_steps + 1 {
                if p.f.members[2]
                    .fixed_progress_inbox(&p.f.wallet, p.f.now)
                    .unwrap()
                {
                    break;
                }
            }
            assert!(p.f.members[2].fixed_inbox_check.is_none());
            unaccepted(&p);
            assert!(!p.f.members[2]
                .ledger
                .signing_reduction_pending(&p.f.txid)
                .unwrap());
        }
        assert!(capture.entries().is_empty());
        cleanup(p);
    }
}

#[test]
fn tally_manifest_inbox_driver_services_relay_between_public_steps() {
    let mut p = fixture(false, false);
    assert!(!p.f.members[2]
        .fixed_progress_inbox(&p.f.wallet, p.f.now)
        .unwrap());
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let before = p.f.history.lock().unwrap().ordinary_steps;
    p.f.history
        .lock()
        .unwrap()
        .time
        .store(p.f.now, Ordering::Relaxed);
    sample(&mut p.f.members[2], 150);
    let drive = p.f.members[2]
        .drive_test_complete(&p.f.wallet, &At, p.f.now)
        .unwrap();
    assert!(drive.cooperative_yield);
    assert!(p.f.history.lock().unwrap().ordinary_steps > before);
    assert!(p.f.members[2].fixed_inbox_check.is_some());
    unaccepted(&p);
    assert!(capture.entries().is_empty());
    cleanup(p);
}

#[test]
fn tally_manifest_inbox_changed_wallet_facts_never_adopt_the_old_proof() {
    for musig in [false, true] {
        let mut p = fixture(musig, false);
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        for _ in 0..p.public_steps + 2 {
            assert!(!p.f.members[2]
                .fixed_progress_inbox(&p.f.wallet, p.f.now)
                .unwrap());
        }
        let mut coin = p.f.wallet.0.clone();
        coin.txout.value += bitcoin::Amount::from_sat(1);
        assert!(p.f.members[2]
            .fixed_progress_inbox(&Wallet(coin), p.f.now)
            .unwrap());
        assert!(p.f.members[2].fixed_inbox_check.is_none());
        unaccepted(&p);
        assert!(capture.entries().is_empty());
        cleanup(p);
    }
}

#[test]
fn tally_public_inbox_continuation_advances_one_original_without_relay_or_private_work() {
    for musig in [false, true] {
        let mut p = fixture(musig, false);
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let ordinary_steps = p.f.history.lock().unwrap().ordinary_steps;
        let journal = p.f.members[2].ledger.fixed_test_journal().fixed_acts;
        let end = crate::elapsed::Deadline::after(Duration::from_secs(30)).unwrap();
        // A ready inbox object is not yet an owned continuation. This call
        // cannot use a stale hint to select it or start unrelated public work.
        assert!(!p.f.members[2].public_inbox_continuation_ready());
        assert!(!p.f.members[2]
            .continue_public_inbox_until(&p.f.wallet, p.f.now, end)
            .unwrap());
        unaccepted(&p);
        assert!(!p.f.members[2]
            .fixed_progress_inbox(&p.f.wallet, p.f.now)
            .unwrap());
        assert!(p.f.members[2].public_inbox_continuation_ready());
        // An expired request does not consume a verification unit or discard
        // the public owner. A later separately admitted call may resume it.
        assert!(!p.f.members[2]
            .continue_public_inbox_until(
                &p.f.wallet,
                p.f.now,
                crate::elapsed::Deadline::expired()
            )
            .unwrap());
        for _ in 0..p.public_steps + 1 {
            assert!(p.f.members[2]
                .continue_public_inbox_until(&p.f.wallet, p.f.now, end)
                .unwrap());
            assert!(p.f.members[2].public_inbox_continuation_ready());
            unaccepted(&p);
        }
        assert!(p.f.members[2]
            .continue_public_inbox_until(&p.f.wallet, p.f.now, end)
            .unwrap());
        assert!(!p.f.members[2].public_inbox_continuation_ready());
        drain_storage(&mut p.f.members[2]).unwrap();
        assert!(p.f.members[2].ledger.motion(&p.f.txid).unwrap().is_some());
        assert_eq!(
            p.f.members[2]
                .fixed_held_session(&p.f.wallet, &p.f.txid)
                .unwrap()
                .unwrap()
                .id(),
            p.id
        );
        assert!(p.f.members[2]
            .ledger
            .exact_authorization(&p.f.txid)
            .unwrap()
            .is_none());
        assert!(!p.f.members[2]
            .continue_public_inbox_until(&p.f.wallet, p.f.now, end)
            .unwrap());
        assert_eq!(p.f.history.lock().unwrap().ordinary_steps, ordinary_steps);
        assert_eq!(
            p.f.members[2].ledger.fixed_test_journal().fixed_acts,
            journal
        );
        assert!(capture.entries().is_empty());
        cleanup(p);
    }
}

#[test]
fn tally_public_inbox_continuation_rejects_changed_source_and_current_wallet() {
    for missing_source in [false, true] {
        let mut p = fixture(false, false);
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let end = crate::elapsed::Deadline::after(Duration::from_secs(30)).unwrap();
        assert!(!p.f.members[2]
            .fixed_progress_inbox(&p.f.wallet, p.f.now)
            .unwrap());
        if missing_source {
            let db = p.f.members[2].ledger.connection();
            db.execute(
                "DELETE FROM fixed_inbox_parts WHERE slot=?1",
                [p.slot.as_slice()],
            )
            .unwrap();
            let _ = p.f.members[2].continue_public_inbox_until(&p.f.wallet, p.f.now, end);
        } else {
            for _ in 0..p.public_steps + 1 {
                assert!(p.f.members[2]
                    .continue_public_inbox_until(&p.f.wallet, p.f.now, end)
                    .unwrap());
            }
            assert!(p.f.members[2]
                .continue_public_inbox_until(&CrashWallet(vec![]), p.f.now, end)
                .unwrap());
        }
        assert!(!p.f.members[2].public_inbox_continuation_ready());
        unaccepted(&p);
        assert!(capture.entries().is_empty());
        cleanup(p);
    }
}

#[test]
fn tally_manifest_inbox_missing_slot_refuses_the_retained_proof() {
    for musig in [false, true] {
        let mut p = fixture(musig, false);
        assert!(!p.f.members[2]
            .fixed_progress_inbox(&p.f.wallet, p.f.now)
            .unwrap());
        assert!(p.f.members[2].fixed_inbox_check.is_some());
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        p.f.members[2]
            .ledger
            .connection()
            .execute(
                "DELETE FROM fixed_inbox_slots WHERE slot=?1",
                [p.slot.as_slice()],
            )
            .unwrap();
        assert_eq!(
            p.f.members[2].fixed_progress_inbox(&p.f.wallet, p.f.now),
            Err(SpendError::Store(LedgerError::Io))
        );
        assert!(p.f.members[2].fixed_inbox_check.is_none());
        unaccepted(&p);
        assert!(capture.entries().is_empty());
        cleanup(p);
    }
}
