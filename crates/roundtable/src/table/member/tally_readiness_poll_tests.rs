//! An unavailable public selection cannot spend a full wallet-context rebuild.
//! A positive precheck still has to validate current wallet and live evidence.
use super::*;
use std::cell::Cell;

struct ObservedWallet<'a> {
    wallet: &'a Wallet,
    reads: Cell<usize>,
    unavailable: bool,
    revoke: Option<Authority>,
}
impl WalletView for ObservedWallet<'_> {
    fn resolve(&self, outpoint: &OutPoint) -> Option<ResolvedInput> {
        self.reads.set(self.reads.get() + 1);
        if let Some(authority) = &self.revoke {
            authority.revoke();
        }
        (!self.unavailable)
            .then(|| self.wallet.resolve(outpoint))
            .flatten()
    }
}

#[test]
fn tally_discovery_scheduling_preserves_original_reads_without_permission_both_schemes() {
    for musig in [false, true] {
        let (mut f, review, _) = ready(musig);
        refresh_before_approval(&mut f);
        let m = &mut f.members[0];
        let pending = m.tally_test_pending_peer().unwrap();
        let proof = m.tally_test_peer_refresh_state(1).0;
        let journal = m.ledger.fixed_test_journal().journal_bytes();
        let windows = m.ledger.nonce_windows().unwrap();
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let original_history = {
            let h = f.history.lock().unwrap();
            (h.events.clone(), h.requests, h.publications, h.connections)
        };
        for _ in 0..3 {
            m.schedule_tally_proposal_discovery(&f.txid).unwrap();
            assert_eq!(m.tally_test_pending_peer(), Some(pending));
            assert_eq!(m.tally_test_peer_refresh_state(1).0, proof);
            assert_eq!(m.tally_test_discovery_state(), (true, true, 1));
        }
        let absent = Txid::from_byte_array([0x91; 32]);
        assert_eq!(
            m.schedule_tally_proposal_discovery(&absent),
            Err(SpendError::NoSuchMotion)
        );
        assert_eq!(m.tally_test_pending_peer(), Some(pending));
        // Scheduling cannot hide a subsequently unavailable wallet or renew
        // chain evidence. The real approval path must still refuse.
        let wallet = ObservedWallet {
            wallet: &f.wallet,
            reads: Cell::new(0),
            unavailable: true,
            revoke: None,
        };
        m.clear_tally_chain();
        m.schedule_tally_proposal_discovery(&f.txid).unwrap();
        assert!(m.commit_approval(&wallet, &Chain, &review, f.now).is_err());
        assert!(m.ledger.exact_authorization(&f.txid).unwrap().is_none());
        assert!(m
            .ledger
            .fixed_proposer_for_payment(&f.txid, 0)
            .unwrap()
            .is_none());
        assert_eq!(m.ledger.fixed_test_journal().journal_bytes(), journal);
        assert_eq!(m.ledger.nonce_windows().unwrap(), windows);
        let h = f.history.lock().unwrap();
        assert_eq!(
            (h.events.clone(), h.requests, h.publications, h.connections),
            original_history
        );
        drop(h);
        assert!(capture.entries().is_empty());
        drop(f.members);
        for layout in f.layouts {
            std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
        }
    }
}

#[test]
fn tally_discovery_selection_change_retires_only_the_old_intent_both_schemes() {
    for musig in [false, true] {
        let (mut f, _, _) = ready(musig);
        refresh_before_approval(&mut f);
        let m = &mut f.members[0];
        let old_read = m.tally_test_pending_peer().unwrap();
        let stored = m.ledger.motion(&f.txid).unwrap().unwrap();
        let mut next = Psbt::deserialize(&stored.psbt).unwrap();
        next.unsigned_tx.output[0].value =
            bitcoin::Amount::from_sat(next.unsigned_tx.output[0].value.to_sat() - 1);
        let next = m
            .review_payment_at(&f.wallet, &next.serialize(), "new selection", f.now)
            .unwrap();
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        m.schedule_tally_proposal_discovery(&next.txid()).unwrap();
        assert!(m.tally_test_pending_peer().is_none());
        assert!(!m.tally_test_peer_current(old_read.0));
        assert_eq!(m.tally_test_discovery_state(), (true, false, 0));
        m.tally_test_drive_peer(f.now).unwrap();
        let current = m.tally_test_pending_peer().unwrap();
        let journal = m.ledger.fixed_test_journal().journal_bytes();
        let windows = m.ledger.nonce_windows().unwrap();
        for _ in 0..3 {
            m.schedule_tally_proposal_discovery(&next.txid()).unwrap();
            assert_eq!(m.tally_test_pending_peer(), Some(current));
            assert_eq!(m.tally_test_discovery_state(), (true, true, 0));
        }
        assert!(m
            .ledger
            .exact_authorization(&next.txid())
            .unwrap()
            .is_none());
        assert!(m.ledger.exact_authorization(&f.txid).unwrap().is_none());
        assert_eq!(m.ledger.fixed_test_journal().journal_bytes(), journal);
        assert_eq!(m.ledger.nonce_windows().unwrap(), windows);
        assert!(capture.entries().is_empty());
        drop(f.members);
        for layout in f.layouts {
            std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
        }
    }
}

#[test]
fn tally_readiness_poll_defers_context_until_inventory_is_current_both_schemes() {
    for musig in [false, true] {
        let (mut f, _, _) = ready(musig);
        let m = &mut f.members[0];
        let wallet = ObservedWallet {
            wallet: &f.wallet,
            reads: Cell::new(0),
            unavailable: false,
            revoke: None,
        };
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        sample(m, 150);
        assert_eq!(
            m.tally_proposal_readiness(&wallet, &f.txid).unwrap(),
            Some(R::Ready)
        );
        assert!(
            wallet.reads.get() > 0,
            "Ready requires current wallet resolution"
        );
        m.tally_test_expire_discovery(f.txid);
        m.tally_test_shorten_peer_read(1, Duration::ZERO);
        let journal = m.ledger.fixed_test_journal().journal_bytes();
        let events = f.history.lock().unwrap().events.clone();
        wallet.reads.set(0);
        for _ in 0..3 {
            sample(m, 150);
            assert_eq!(
                m.tally_proposal_readiness(&wallet, &f.txid).unwrap(),
                Some(R::Checking)
            );
        }
        assert_eq!(
            wallet.reads.get(),
            0,
            "missing live peer evidence must yield before full context construction"
        );
        assert_eq!(m.ledger.fixed_test_journal().journal_bytes(), journal);
        assert_eq!(f.history.lock().unwrap().events, events);
        assert!(m.ledger.exact_authorization(&f.txid).unwrap().is_none());
        assert!(capture.entries().is_empty());
        drop(f.members);
        for layout in f.layouts {
            std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
        }
    }
}

#[test]
fn tally_readiness_poll_candidate_does_not_replace_current_wallet_or_authority_both_schemes() {
    for musig in [false, true] {
        for revoke in [false, true] {
            let (mut f, review, _) = ready(musig);
            let m = &mut f.members[0];
            let wallet = ObservedWallet {
                wallet: &f.wallet,
                reads: Cell::new(0),
                unavailable: !revoke,
                revoke: revoke.then(|| m.runtime.tally_authority().unwrap()),
            };
            let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
            sample(m, 150);
            let result = m.tally_proposal_readiness(&wallet, &f.txid);
            assert!(
                wallet.reads.get() > 0,
                "positive inventory must still resolve the current wallet"
            );
            if revoke {
                assert_eq!(result, Ok(Some(R::StorageUnavailable)));
            } else {
                assert_eq!(result, Err(SpendError::UnknownInput));
            }
            assert!(m.commit_approval(&wallet, &Chain, &review, f.now).is_err());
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
