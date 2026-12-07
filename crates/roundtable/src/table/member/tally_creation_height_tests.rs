use super::*;

fn own_heights(ledger: &Ledger) -> BTreeSet<u32> {
    ledger
        .tally_supply()
        .unwrap()
        .windows
        .values()
        .filter(|w| !w.retired)
        .map(|w| w.decoded().unwrap().header.created_height)
        .collect()
}

#[test]
fn tally_creation_heights_current_journal_retirement_and_reopen_both_schemes() {
    for musig in [false, true] {
        let mut f = approval_fixture_mode(musig, None);
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let member = &mut f.members[1];
        drain_storage(member).unwrap();
        let expected = own_heights(&member.ledger);
        assert!(!expected.is_empty());
        let journal = member.ledger.fixed_test_journal().journal_bytes();
        let windows = member.ledger.nonce_windows().unwrap();
        let supply = member.ledger.tally_supply().unwrap();
        let history = f.history.lock().unwrap().events.clone();
        for _ in 0..5 {
            assert_eq!(
                member.ledger.tally_own_creation_heights().unwrap(),
                expected
            );
            assert!(member
                .tally_chain_heights()
                .unwrap()
                .unwrap()
                .iter()
                .all(|h| *h == 150));
        }
        assert_eq!(member.ledger.fixed_test_journal().journal_bytes(), journal);
        assert_eq!(member.ledger.nonce_windows().unwrap(), windows);
        assert_eq!(member.ledger.tally_supply().unwrap(), supply);
        assert_eq!(f.history.lock().unwrap().events, history);
        assert!(capture.entries().is_empty());
        // Cached public heights cannot stand in for a current Bitcoin sample.
        member.clear_tally_chain();
        assert!(member.tally_chain_refresh_needed().unwrap());
        let marker = crate::table::nonce_marker::installed().unwrap();
        let maintenance = crate::table::tally_supply::Owner::new(&mut OsEntropy).unwrap();
        for (id, window) in &supply.windows {
            if !window.retired {
                maintenance
                    .retire(&mut member.ledger, marker.as_ref(), *id)
                    .unwrap();
            }
        }
        assert!(own_heights(&member.ledger).is_empty());
        assert!(member
            .ledger
            .tally_own_creation_heights()
            .unwrap()
            .is_empty());
        let retired_journal = member.ledger.fixed_test_journal().journal_bytes();
        let retired_supply = member.ledger.tally_supply().unwrap();
        drop(f.members);
        let reopened = Ledger::open(&f.layouts[1], &mut OsEntropy).unwrap();
        assert!(reopened.tally_own_creation_heights().unwrap().is_empty());
        assert_eq!(reopened.tally_supply().unwrap(), retired_supply);
        assert_eq!(
            reopened.fixed_test_journal().journal_bytes(),
            retired_journal
        );
        assert_eq!(f.history.lock().unwrap().events, history);
        assert!(capture.entries().is_empty());
        drop(reopened);
        for layout in f.layouts {
            std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
        }
    }
}

#[test]
fn tally_creation_heights_warm_cache_refuses_unreadable_journal_and_owner_both_schemes() {
    for musig in [false, true] {
        let mut f = approval_fixture_mode(musig, None);
        let member = &mut f.members[1];
        drain_storage(member).unwrap();
        let expected = own_heights(&member.ledger);
        assert!(!expected.is_empty());
        assert_eq!(
            member.ledger.tally_own_creation_heights().unwrap(),
            expected
        );
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let log = &f.layouts[1].log;
        let missing = log.with_extension("height-test-missing");
        assert!(!missing.exists());
        std::fs::rename(log, &missing).unwrap();
        let result = member.tally_chain_heights();
        std::fs::rename(&missing, log).unwrap();
        assert!(result.is_err());
        assert_eq!(
            member.ledger.tally_own_creation_heights().unwrap(),
            expected
        );
        member.ledger.require_reopen();
        assert!(member.tally_chain_heights().is_err());
        assert!(member.ledger.tally_own_creation_heights().is_err());
        assert!(capture.entries().is_empty());
        drop(f.members);
        let reopened = Ledger::open(&f.layouts[1], &mut OsEntropy).unwrap();
        assert_eq!(reopened.tally_own_creation_heights().unwrap(), expected);
        assert!(capture.entries().is_empty());
        drop(reopened);
        for layout in f.layouts {
            std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
        }
    }
}
