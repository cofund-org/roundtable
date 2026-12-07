use super::*;

fn drain_display(
    member: &mut Member,
    wallet: &impl WalletView,
    now: u64,
    end: crate::elapsed::Deadline,
) -> usize {
    let mut steps = 0;
    while member.display_step_ready() {
        assert!(end.remaining().is_ok());
        assert!(member
            .continue_public_inbox_until(wallet, now, end)
            .unwrap());
        steps += 1;
    }
    steps
}

fn settled_display(
    member: &mut Member,
    wallet: &impl WalletView,
    txid: &Txid,
    now: u64,
    end: crate::elapsed::Deadline,
) -> Result<Option<crate::app::observations::TallyStatus>, SpendError> {
    loop {
        match member.observe_tally_payment_status(wallet, txid, true)? {
            Some(value) if value.projection_pending => {
                assert!(value.sessions.is_empty() && !value.can_approve);
                assert!(drain_display(member, wallet, now, end) > 0);
            }
            value => return Ok(value),
        }
    }
}

#[test]
fn held_display_reauthenticates_the_manifest_and_approval_after_public_work() {
    use crate::app::observations::TallyWorkState;
    for musig in [false, true] {
        let mut f = restored_two_inputs(musig);
        let txid = f.f.txid;
        let member = &mut f.f.members[1];
        let wallet = &f.f.wallet;
        let journal = member.ledger.fixed_test_journal();
        let ticket = journal.admission.fixed_by_proposer[&(txid.to_byte_array(), 0)];
        let manifest_ref = journal.admission.entries[&ticket].prepared.bundle.clone();
        let layout = StoreLayout::beside(&f.backup, "member");
        let path = layout
            .signing
            .join("objects")
            .join(crate::socket::event::lower_hex(&manifest_ref.digest));
        let bytes = std::fs::read(&path).unwrap();
        let perms = std::fs::metadata(&path).unwrap().permissions();
        let original = member.ledger.fixed_read_object(f.slot).unwrap();
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let oracle = member
            .tally_payment_status(wallet, &txid)
            .unwrap()
            .unwrap()
            .into_observation();
        assert!(oracle
            .sessions
            .iter()
            .flat_map(|s| &s.groups)
            .any(|g| g.verified & 2 != 0));
        member.fixed_manifest_cache = Default::default();
        // A list observation relinquishes an unfinished job when its payment
        // is removed from the watched set. A later detail owns a fresh job.
        assert!(
            member
                .observe_tally_payment_status(wallet, &txid, false)
                .unwrap()
                .unwrap()
                .projection_pending
        );
        assert!(member.display_step_ready());
        member.retain_tally_display_interests(None, &[]);
        assert!(!member.display_step_ready());
        assert!(
            member
                .observe_approval_signature(wallet, &txid)
                .unwrap()
                .is_pending(),
            "a cold receipt cannot claim a signature from an unfinished proof"
        );
        let sample = member
            .observe_tally_payment_status(wallet, &txid, true)
            .unwrap()
            .unwrap();
        assert!(sample.projection_pending && sample.sessions.is_empty() && !sample.can_approve);
        assert_eq!(sample.work, TallyWorkState::Verifying);
        assert!(member
            .observe_proposal_contributions(wallet, &txid)
            .unwrap()
            .is_pending());
        assert!(!member
            .continue_public_inbox_until(
                wallet,
                f.f.now,
                crate::elapsed::Deadline::expired()
            )
            .unwrap());
        assert!(matches!(
            member.observe_tally_payment_status(&CrashWallet(vec![]), &txid, true),
            Err(SpendError::UnknownInput)
        ));
        assert!(!member.display_step_ready());
        assert!(
            member
                .observe_tally_payment_status(wallet, &txid, true)
                .unwrap()
                .unwrap()
                .projection_pending
        );
        let end = crate::elapsed::Deadline::after(Duration::from_secs(30)).unwrap();
        // A cold canonical decode is a separate public turn. A parsed
        // snapshot alone cannot replace a missing protected source.
        assert_eq!(drain_display(member, wallet, f.f.now, end), 1);
        std::fs::remove_file(&path).unwrap();
        assert!(member
            .observe_tally_payment_status(wallet, &txid, true)
            .is_err());
        // The binding publishes this withdrawn sample when the proof file cannot be read.
        let failed = member
            .pending_tally_payment_status(wallet, &txid)
            .unwrap()
            .unwrap();
        assert_eq!(failed.work, TallyWorkState::Unknown);
        assert!(failed.sessions.is_empty() && !failed.can_approve);
        std::fs::write(&path, &bytes).unwrap();
        std::fs::set_permissions(&path, perms.clone()).unwrap();
        assert!(
            member
                .observe_tally_payment_status(wallet, &txid, true)
                .unwrap()
                .unwrap()
                .projection_pending
        );
        assert_eq!(drain_display(member, wallet, f.f.now, end), 1);
        assert!(
            member
                .observe_tally_payment_status(wallet, &txid, true)
                .unwrap()
                .unwrap()
                .projection_pending
        );
        assert!(drain_display(member, wallet, f.f.now, end) > 2);
        std::fs::remove_file(&path).unwrap();
        assert!(
            member
                .observe_tally_payment_status(wallet, &txid, true)
                .is_err(),
            "a finished proof cannot replace the current protected bundle"
        );
        std::fs::write(&path, bytes).unwrap();
        std::fs::set_permissions(&path, perms).unwrap();

        // The first pass finishes the manifest. The next observation starts
        // Bob's genuine two-input approval, also recovered from his live slot.
        assert!(
            member
                .observe_tally_payment_status(wallet, &txid, true)
                .unwrap()
                .unwrap()
                .projection_pending
        );
        assert_eq!(drain_display(member, wallet, f.f.now, end), 1);
        assert!(
            member
                .observe_tally_payment_status(wallet, &txid, true)
                .unwrap()
                .unwrap()
                .projection_pending
        );
        assert!(drain_display(member, wallet, f.f.now, end) > 0);
        assert!(
            member
                .observe_tally_payment_status(wallet, &txid, true)
                .unwrap()
                .unwrap()
                .projection_pending
        );
        let vote_steps = drain_display(member, wallet, f.f.now, end);
        let body = crate::motion::sign_protocol::Approval::decode(&original.body).unwrap();
        assert_eq!(
            vote_steps,
            body.contributions
                .iter()
                .map(|g| g.partials.len())
                .sum::<usize>()
        );

        // The live wallet owns an exclusive SQLite connection. Inject the fixture through that owner.
        let mut broken = original.originals[0].clone();
        broken[0] ^= 1;
        assert_eq!(
            member
                .ledger
                .connection()
                .execute(
                    "UPDATE fixed_inbox_parts SET seal=?2 WHERE slot=?1 AND part=0",
                    rusqlite::params![f.slot.as_slice(), broken]
                )
                .unwrap(),
            1
        );
        match member.observe_tally_payment_status(wallet, &txid, true) {
            Ok(Some(status)) => assert!(status
                .sessions
                .iter()
                .all(|s| s.groups.iter().all(|g| g.verified & 2 == 0))),
            Err(_) => {}
            Ok(None) => panic!("Tally is enabled"),
        }
        member
            .ledger
            .connection()
            .execute(
                "UPDATE fixed_inbox_parts SET seal=?2 WHERE slot=?1 AND part=0",
                rusqlite::params![f.slot.as_slice(), &original.originals[0]],
            )
            .unwrap();
        let current = settled_display(member, wallet, &txid, f.f.now, end)
            .unwrap()
            .unwrap();
        assert_eq!(current, oracle);
        let end = crate::elapsed::Deadline::after(Duration::from_secs(5)).unwrap();
        let own = loop {
            match member.observe_approval_signature(wallet, &txid).unwrap() {
                std::task::Poll::Ready(signed) => break signed,
                std::task::Poll::Pending => {
                    assert!(drain_display(member, wallet, f.f.now, end) > 0);
                }
            }
        };
        assert!(own, "Bob's own authenticated partial vector is present");
        let direct = member.proposal_contributions(wallet, &txid).unwrap();
        loop {
            match member
                .observe_proposal_contributions(wallet, &txid)
                .unwrap()
            {
                std::task::Poll::Ready(rows) => {
                    assert_eq!(rows, direct);
                    break;
                }
                std::task::Poll::Pending => {
                    assert!(
                        end.remaining().is_ok()
                            && member
                                .continue_public_inbox_until(wallet, f.f.now, end)
                                .unwrap()
                    );
                }
            }
        }
        // A changed input is a different verification context even when the
        // original transaction and every protected byte remain available.
        let mut coins = wallet.0.clone();
        coins[0].txout.value += bitcoin::Amount::from_sat(1);
        let changed = CrashWallet(coins);
        let direct = member
            .tally_payment_status(&changed, &txid)
            .map(|s| s.map(|v| v.into_observation()));
        let differing = settled_display(member, &changed, &txid, f.f.now, end);
        assert_eq!(differing, direct);
        assert_ne!(
            differing.as_ref().ok().and_then(|s| s.as_ref()),
            Some(&oracle)
        );
        let known_wallet = member.identity.wallet_id;
        member.identity.wallet_id[0] ^= 1;
        let direct = member
            .tally_payment_status(wallet, &txid)
            .map(|s| s.map(|v| v.into_observation()));
        assert!(direct.is_err());
        let observed = settled_display(member, wallet, &txid, f.f.now, end);
        assert_eq!(observed, direct);
        member.identity.wallet_id = known_wallet;
        assert!(capture.entries().is_empty());
        assert_eq!(
            member.ledger.fixed_test_journal().journal_bytes(),
            journal.journal_bytes()
        );
    }
}

#[test]
fn ordinary_relay_turn_settles_a_cold_display_without_advancing_a_busy_inbox() {
    for musig in [false, true] {
        // This fixture has an authenticated approval waiting in the inbox.
        let mut incoming = restored_two_inputs(musig);
        let txid = incoming.f.txid;
        let member = &mut incoming.f.members[1];
        member.fixed_manifest_cache = Default::default();
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        assert!(
            member
                .observe_tally_payment_status(&incoming.f.wallet, &txid, true)
                .unwrap()
                .unwrap()
                .projection_pending
        );
        assert!(
            !member
                .fixed_progress_inbox(&incoming.f.wallet, incoming.f.now)
                .unwrap(),
            "a partial incoming approval must keep the inbox pending"
        );
        assert!(member.fixed_inbox_check.is_some());
        assert!(capture.entries().is_empty());
        drop(capture);
        drop(incoming);

        // On an idle inbox the same ordinary driver must eventually deliver
        // the original observation. No explicit continuation call is used.
        let mut f = approval_fixture_mode(musig, None);
        let member = &mut f.members[0];
        let expected = member
            .tally_payment_status(&f.wallet, &f.txid)
            .unwrap()
            .unwrap()
            .into_observation();
        member.fixed_manifest_cache = Default::default();
        let sources = member.held_sources(&f.txid).unwrap();
        assert_eq!(sources.len(), 2, "both local references must exist");
        assert_eq!(sources[0].bytes, sources[1].bytes);
        let manifest = crate::motion::sign_protocol::Manifest::decode(&sources[0].bytes).unwrap();
        let components = manifest
            .groups
            .iter()
            .map(|g| g.inputs.len())
            .sum::<usize>();
        // One decode, one layout, one turn per offer and component, one identity and one
        // source reuse. This fixture has no cosigner approval yet.
        let expected_turns = 4 + manifest.offers.len() + components;
        let journal = member.ledger.fixed_test_journal().journal_bytes();
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let mut turns = 0;
        let end = crate::elapsed::Deadline::after(Duration::from_secs(10)).unwrap();
        loop {
            let v = member
                .observe_tally_payment_status(&f.wallet, &f.txid, true)
                .unwrap()
                .unwrap();
            if !v.projection_pending {
                assert_eq!(v, expected);
                break;
            }
            assert!(!v.can_approve && v.sessions.is_empty() && end.remaining().is_ok());
            // A direct detail and an unselected overview are distinct reads.
            // A confirmed payment may be absent from the active overview.
            member.retain_tally_display_interests(None, &[f.txid]);
            let listed = member
                .observe_tally_payment_status(&f.wallet, &f.txid, false)
                .unwrap()
                .unwrap();
            assert!(listed.projection_pending && !listed.can_approve);
            member.retain_tally_display_interests(None, &[]);
            assert!(
                member.display_step_ready(),
                "the overview must not discard a pending detail proof"
            );
            assert!(member.fixed_progress_inbox(&f.wallet, f.now).unwrap());
            turns += 1;
        }
        assert_eq!(turns, expected_turns);
        assert_eq!(member.ledger.fixed_test_journal().journal_bytes(), journal);
        assert!(capture.entries().is_empty());
        drop(f.members);
        for layout in f.layouts {
            std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
        }
    }
}
