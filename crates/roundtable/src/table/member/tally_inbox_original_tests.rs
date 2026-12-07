//! A cold incoming approval must not synchronously verify its original proposal.
use super::*;

#[test]
fn retained_inbox_original_is_bounded_and_required_again_at_adoption() {
    for musig in [false, true] {
        for lose_original in [false, true] {
            let mut f = restored_two_inputs(musig);
            let m = &mut f.f.members[1];
            let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
            let sources = m.held_sources(&f.f.txid).unwrap();
            assert!(!sources.is_empty());
            let journal = m.ledger.fixed_test_journal();
            let ticket = journal.admission.fixed_by_proposer[&(f.f.txid.to_byte_array(), 0)];
            let reference = &journal.admission.entries[&ticket].prepared.bundle;
            let path = StoreLayout::beside(&f.backup, "member")
                .signing
                .join("objects")
                .join(crate::socket::event::lower_hex(&reference.digest));
            let bytes = journal.journal_bytes();
            m.fixed_manifest_cache = Default::default();
            assert!(!m.fixed_progress_inbox(&f.f.wallet, f.f.now).unwrap());
            assert!(
                sources
                    .iter()
                    .all(|s| m.fixed_manifest_cache.get(&s.bytes, s.author).is_none()),
                "cold inbox admission must not verify the original inline"
            );
            assert!(!m
                .continue_public_inbox_until(
                    &f.f.wallet,
                    f.f.now,
                    crate::elapsed::Deadline::expired()
                )
                .unwrap());
            let end = crate::elapsed::Deadline::after(Duration::from_secs(30)).unwrap();
            let mut steps = 0;
            while m.public_inbox_continuation_ready() {
                assert!(
                    end.remaining().is_ok(),
                    "cold original proof did not finish"
                );
                assert!(m
                    .continue_public_inbox_until(&f.f.wallet, f.f.now, end)
                    .unwrap());
                assert_eq!(inbox_state(m, f.slot), 0);
                assert_eq!(m.ledger.fixed_test_journal().journal_bytes(), bytes);
                assert!(capture.entries().is_empty());
                steps += 1;
            }
            assert!(
                steps > if musig { 2 } else { 6 },
                "the original needs its own steps"
            );
            assert!(m.ledger.exact_authorization(&f.f.txid).unwrap().is_none());
            // A finished proof survives cache eviction, but cannot substitute
            // for a missing protected original at the adoption boundary.
            m.fixed_manifest_cache = Default::default();
            if lose_original {
                let hidden = path.with_extension("withheld-original");
                std::fs::rename(&path, &hidden).unwrap();
                let result = m.fixed_progress_inbox(&f.f.wallet, f.f.now);
                std::fs::rename(&hidden, &path).unwrap();
                assert!(result.is_err() || !result.unwrap());
                assert_ne!(inbox_state(m, f.slot), 1);
                assert_eq!(m.ledger.fixed_test_journal().journal_bytes(), bytes);
            } else {
                assert!(!m.fixed_progress_inbox(&f.f.wallet, f.f.now).unwrap());
                assert!(m.storage_pending());
                drain_storage(m).unwrap();
                // MuSig2 is already at quorum here, so adoption also owns
                // the separate public aggregation and durable result steps.
                while inbox_state(m, f.slot) == 0 {
                    assert!(
                        end.remaining().is_ok(),
                        "adoption did not finish: musig={musig}"
                    );
                    if m.public_inbox_continuation_ready() {
                        assert!(m
                            .continue_public_inbox_until(&f.f.wallet, f.f.now, end)
                            .unwrap());
                    } else {
                        m.fixed_progress_inbox(&f.f.wallet, f.f.now).unwrap();
                    }
                    if m.storage_pending() {
                        drain_storage(m).unwrap();
                    }
                    assert!(capture.entries().is_empty());
                }
                assert_eq!(inbox_state(m, f.slot), 1);
            }
            let authorization = m.ledger.exact_authorization(&f.f.txid).unwrap();
            if lose_original {
                assert!(authorization.is_none());
            } else {
                // Recovering our old public output records historical consent,
                // never fresh permission to enter private signing.
                assert!(authorization.unwrap().recovered);
                assert_burn(&f, &f.f.members[1].ledger);
            }
            assert!(capture.entries().is_empty());
        }
    }
}
