use super::*;

// Call only the production public continuation. The selected read must not
// publish a partial vector or invoke a private worker to make progress.
fn finish_retired_rows(
    member: &mut Member,
    wallet: &impl crate::table::seams::WalletView,
    txid: &bitcoin::Txid,
    now: u64,
) -> (usize, Vec<(u8, bool, bool)>) {
    let mut steps = 0;
    let end = crate::elapsed::Deadline::after(Duration::from_secs(10)).unwrap();
    loop {
        assert!(
            end.remaining().is_ok(),
            "retired signer read did not settle"
        );
        match member.observe_proposal_contributions(wallet, txid).unwrap() {
            std::task::Poll::Ready(rows) => return (steps, rows),
            std::task::Poll::Pending => {
                assert!(member.public_inbox_continuation_ready());
                assert!(member
                    .continue_public_inbox_until(wallet, now, end)
                    .unwrap());
                steps += 1;
            }
        }
    }
}

#[test]
fn tally_retired_proposer_signer_rows_rebuild_from_authenticated_originals() {
    for (musig, subset) in [(false, false), (true, false), (false, true)] {
        let setup = if musig {
            setup_mode(true)
        } else {
            setup_quorum(2, 3)
        };
        let mut f = if subset {
            two_input_fixture_with_suppliers(setup, 2)
        } else {
            two_input_fixture(setup)
        };
        if subset {
            assert_eq!(f.checked.profile().owners.len(), 3);
            assert_eq!(
                f.checked
                    .manifest()
                    .groups
                    .iter()
                    .map(|g| g.mask)
                    .collect::<Vec<_>>(),
                vec![3],
                "Alice's authentic proposal selected only Alice and Bob",
            );
        }
        let original = f.f.members[1].ledger.fixed_read_object(f.slot).unwrap();
        let txid = f.f.txid;
        let proposer = &mut f.f.members[0];
        let owners: Vec<_> = proposer.joins.values().map(|(key, _)| *key).collect();
        let table = Table {
            wallet: proposer.identity.wallet_id,
            configuration: f.checked.profile().configuration,
            scheme: proposer.fixed_scheme().unwrap(),
            owners: &owners,
            local: Some(0),
        };
        let opened = crate::envelope::open::open_seal(
            &proposer.stream,
            &table.wallet,
            &original.originals[0],
        )
        .unwrap();
        let candidate = Candidate::prepare(&opened, &table).unwrap().unwrap();
        proposer
            .ledger
            .fixed_intake(candidate, owners.len() as u8, f.f.now)
            .unwrap();
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let end = crate::elapsed::Deadline::after(Duration::from_secs(30)).unwrap();
        loop {
            if proposer
                .ledger
                .fixed_payment(&txid)
                .unwrap()
                .is_some_and(|p| p.private_work_retired)
            {
                break;
            }
            assert!(
                end.remaining().is_ok(),
                "original final delivery did not retire private work"
            );
            proposer.ledger.musig2_chain_checked(txid, true);
            proposer
                .progress_signing_pending(&f.f.wallet, f.f.now)
                .unwrap();
            drain_storage(proposer).unwrap();
        }
        assert!(proposer
            .ledger
            .fixed_proposer_for_payment(&txid, 0)
            .unwrap()
            .is_none());
        assert!(!proposer
            .ledger
            .retained_artifacts(&txid)
            .unwrap()
            .is_empty());
        proposer.tally.as_mut().unwrap().disconnect();
        restart(proposer, &f.f.layouts[0], "retired-rows");
        assert!(
            proposer
                .fixed_held_sessions(&f.f.wallet, &txid)
                .unwrap()
                .is_empty(),
            "this test requires the public-fragments path"
        );
        let missing_input = CrashWallet(vec![f.f.wallet.0[0].clone()]);
        assert!(
            matches!(
                proposer.proposal_contributions(&missing_input, &txid),
                Err(SpendError::UnknownInput)
            ),
            "a missing funding input must not establish any unsigned seat"
        );
        assert!(proposer
            .observe_proposal_contributions(&f.f.wallet, &txid)
            .unwrap()
            .is_pending());
        assert!(!proposer
            .continue_public_inbox_until(
                &f.f.wallet,
                f.f.now,
                crate::elapsed::Deadline::expired()
            )
            .unwrap());
        assert!(proposer
            .observe_approval_signature(&f.f.wallet, &Txid::all_zeros())
            .unwrap()
            .is_pending());
        assert!(
            proposer.retired_signer_step_ready(),
            "a receipt for another payment preserves the detail owner"
        );
        // A list refresh cannot cancel a detail read. An explicit different
        // selection abandons its fragment proof and any held-session work.
        proposer.retain_tally_display_interests(None, &[]);
        assert!(proposer.display_step_ready());
        assert_ne!(txid, Txid::all_zeros());
        proposer.retain_tally_display_interests(Some(Txid::all_zeros()), &[]);
        assert!(!proposer.display_step_ready());
        assert!(proposer
            .observe_proposal_contributions(&f.f.wallet, &txid)
            .unwrap()
            .is_pending());
        let end = crate::elapsed::Deadline::after(Duration::from_secs(5)).unwrap();
        assert!(proposer
            .continue_public_inbox_until(&f.f.wallet, f.f.now, end)
            .unwrap());
        assert!(matches!(
            proposer.observe_proposal_contributions(&missing_input, &txid),
            Err(SpendError::UnknownInput)
        ));
        assert!(!proposer.retired_signer_step_ready());
        assert!(proposer
            .observe_proposal_contributions(&f.f.wallet, &txid)
            .unwrap()
            .is_pending());
        assert!(proposer
            .continue_public_inbox_until(&f.f.wallet, f.f.now, end)
            .unwrap());

        // Drop one actual fragment while the public checker owns its earlier
        // bytes. Finishing that math cannot establish that its source still exists.
        let fragment = proposer.ledger.retained_artifacts(&txid).unwrap().into_iter().find(|a| {
            let opened = crate::envelope::open::open_seal(&proposer.stream, &table.wallet, &a.seal_json).unwrap();
            matches!(opened.payload, Payload::FixedSigning { body, .. } if crate::motion::sign_protocol::Fragment::decode(&body).is_ok())
        }).unwrap();
        while proposer.retired_signer_step_ready() {
            assert!(proposer
                .continue_public_inbox_until(&f.f.wallet, f.f.now, end)
                .unwrap());
        }
        proposer
            .ledger
            .connection()
            .execute(
                "DELETE FROM retained_artifacts WHERE logical_id=?1",
                [fragment.logical_id.as_slice()],
            )
            .unwrap();
        let (_, absent) = finish_retired_rows(proposer, &f.f.wallet, &txid, f.f.now);
        assert!(
            absent.iter().all(|r| !r.2),
            "a removed manifest cannot identify a signer"
        );
        proposer.ledger.connection().execute(
            "INSERT INTO retained_artifacts(logical_id,author,seal_json,txid,retained_at,next_refresh_at) VALUES(?1,?2,?3,?4,?5,?5)",
            rusqlite::params![fragment.logical_id.as_slice(), fragment.author.serialize().as_slice(), fragment.seal_json, txid.to_byte_array().as_slice(), f.f.now],
        ).unwrap();
        let (steps, observed) = finish_retired_rows(proposer, &f.f.wallet, &txid, f.f.now);
        let components: usize = f
            .checked
            .manifest()
            .groups
            .iter()
            .map(|g| g.inputs.len())
            .sum();
        assert!(
            steps >= 2 + components + 2,
            "manifest and approval must each yield"
        );
        assert_eq!(
            finish_retired_rows(proposer, &f.f.wallet, &txid, f.f.now),
            (0, observed.clone())
        );
        let mut changed_funding = CrashWallet(f.f.wallet.0.clone());
        changed_funding.0[1].txout.value += bitcoin::Amount::from_sat(1);
        let expected = proposer.proposal_contributions(&changed_funding, &txid);
        let observed_change = proposer.observe_proposal_contributions(&changed_funding, &txid);
        match (expected, observed_change) {
            (Ok(direct), Ok(std::task::Poll::Pending)) => {
                let (changed_steps, changed_rows) =
                    finish_retired_rows(proposer, &changed_funding, &txid, f.f.now);
                assert!(changed_steps > 0);
                assert_eq!(changed_rows, direct);
                assert!(
                    changed_rows.iter().all(|row| !row.2),
                    "stale signature credit"
                );
                eprintln!("Retired changed-funding control: musig={musig} steps={changed_steps} verified=0");
            }
            (Err(direct), Err(error)) => assert_eq!(error, direct),
            other => panic!("changed funding reused the previous observation: {other:?}"),
        }
        assert!(!proposer.retired_signer_step_ready());
        assert!(proposer
            .observe_proposal_contributions(&f.f.wallet, &txid)
            .unwrap()
            .is_pending());
        let wallet_id = proposer.identity.wallet_id;
        proposer.identity.wallet_id[0] ^= 1;
        assert!(proposer
            .observe_proposal_contributions(&f.f.wallet, &txid)
            .is_err());
        assert!(!proposer.retired_signer_step_ready());
        proposer.identity.wallet_id = wallet_id;
        assert_eq!(
            finish_retired_rows(proposer, &f.f.wallet, &txid, f.f.now).1,
            observed
        );
        let rows = proposer.proposal_contributions(&f.f.wallet, &txid).unwrap();
        assert_eq!(observed, rows);
        assert!(
            matches!(
                proposer.proposal_contributions(&missing_input, &txid),
                Err(SpendError::UnknownInput)
            ),
            "a warm public proof must still require the currently held funding facts"
        );
        assert_eq!(
            rows[0],
            (0, true, true),
            "original proposer after retirement"
        );
        assert_eq!(
            rows[1],
            (1, true, true),
            "Bob's original contribution after retirement"
        );
        if !musig {
            assert_eq!(
                rows[2],
                (2, !subset, false),
                "only membership in a published group establishes preparation for Carol"
            );
        }
        // The final transaction and original manifest still exist, but they
        // cannot replace the now missing signer-specific public contribution.
        proposer.retired_signer_read = None;
        assert!(proposer
            .observe_proposal_contributions(&f.f.wallet, &txid)
            .unwrap()
            .is_pending());
        let end = crate::elapsed::Deadline::after(Duration::from_secs(5)).unwrap();
        while proposer.retired_signer_step_ready() {
            assert!(proposer
                .continue_public_inbox_until(&f.f.wallet, f.f.now, end)
                .unwrap());
        }
        assert!(proposer
            .observe_proposal_contributions(&f.f.wallet, &txid)
            .unwrap()
            .is_pending());
        assert!(proposer
            .continue_public_inbox_until(&f.f.wallet, f.f.now, end)
            .unwrap());
        proposer.ledger.fixed_inbox_outcome(f.slot, false).unwrap();
        let without_bob = proposer.proposal_contributions(&f.f.wallet, &txid).unwrap();
        assert_eq!(
            finish_retired_rows(proposer, &f.f.wallet, &txid, f.f.now).1,
            without_bob
        );
        assert_eq!(without_bob[0], (0, true, true));
        assert_eq!(without_bob[1], (1, true, false));
        let wrong = crate::envelope::build::build_seal(
            &proposer.stream,
            &proposer.seal,
            &Payload::FixedSigning {
                wallet_id: [0xee; 32],
                unsigned_txid: txid,
                body: original.body.clone(),
            },
            &proposer.identity.wallet_id,
            f.f.now + 1,
            &mut proposer.runtime,
        )
        .unwrap();
        let opened = crate::envelope::open::open_seal(
            &proposer.stream,
            &proposer.identity.wallet_id,
            &wrong,
        )
        .unwrap();
        proposer.ledger.connection().execute(
            "INSERT INTO retained_artifacts(logical_id,author,seal_json,txid,retained_at,next_refresh_at) VALUES(?1,?2,?3,?4,?5,?5)",
            rusqlite::params![opened.logical_id.as_slice(), opened.author.serialize().as_slice(), wrong,
                txid.to_byte_array().as_slice(), f.f.now],
        ).unwrap();
        assert!(matches!(
            proposer.proposal_contributions(&f.f.wallet, &txid),
            Err(SpendError::InvalidPayment)
        ));
        assert!(matches!(
            proposer.observe_proposal_contributions(&f.f.wallet, &txid),
            Err(SpendError::InvalidPayment)
        ));
        assert!(!proposer.retired_signer_step_ready());
        assert!(capture.entries().is_empty());
    }
}
