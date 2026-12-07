//! Scope admission controls using real two-input signatures and authenticated seals.
//! The courier integration is exercised by the delayed-signature repair tests.
use super::*;
use crate::envelope::open::Opened;
use std::task::Poll;

fn scope(member: &mut Member) -> &mut crate::table::member::tally::repair::Scope {
    member
        .tally
        .as_mut()
        .unwrap()
        .repair
        .active
        .as_mut()
        .unwrap()
}

fn start(f: &mut Fixture<CrashWallet>) -> Opened {
    let m = &mut f.f.members[1];
    let original = m.ledger.fixed_read_object(f.slot).unwrap();
    let opened =
        crate::envelope::open::open_seal(&m.stream, &m.identity.wallet_id, &original.originals[0])
            .unwrap();
    m.fixed_manifest_cache = Default::default();
    m.request_tally_repair(&f.f.wallet, &f.f.txid).unwrap();
    let end = crate::elapsed::Deadline::after(Duration::from_secs(20)).unwrap();
    while m.tally.as_ref().unwrap().repair.active.is_none() {
        assert!(
            end.remaining().is_ok(),
            "original repair scope did not start"
        );
        m.tally_repair_turn(&f.f.wallet, f.f.now, Some(end))
            .unwrap();
    }
    opened
}

#[test]
fn tally_repair_approval_checks_every_partial_before_accepting_a_replay() {
    for musig in [false, true] {
        let mut f = restored_two_inputs(musig);
        let original = start(&mut f);
        let m = &mut f.f.members[1];
        let Payload::FixedSigning { body, .. } = &original.payload else {
            panic!("approval")
        };
        let mut invalid = crate::motion::sign_protocol::Approval::decode(body).unwrap();
        let components: usize = invalid.contributions.iter().map(|c| c.partials.len()).sum();
        assert!(components >= 2);
        // Keep the authenticated author and all but the final partial valid.
        invalid
            .contributions
            .last_mut()
            .unwrap()
            .partials
            .last_mut()
            .unwrap()[0] ^= 1;
        let seal = crate::envelope::build::build_seal(
            &m.stream,
            &m.seal,
            &Payload::FixedSigning {
                wallet_id: m.identity.wallet_id,
                unsigned_txid: f.f.txid,
                body: invalid.encode().unwrap(),
            },
            &m.identity.wallet_id,
            f.f.now,
            &mut OsEntropy,
        )
        .unwrap();
        let invalid =
            crate::envelope::open::open_seal(&m.stream, &m.identity.wallet_id, &seal).unwrap();
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let journal = m.ledger.fixed_test_journal().journal_bytes();
        m.tally_test_repair_event_limit(2);
        let end = crate::elapsed::Deadline::after(Duration::from_secs(20)).unwrap();
        for (event, opened, expected) in [([71; 32], &invalid, false), ([72; 32], &original, true)]
        {
            assert!(scope(m).admit(event, 100));
            assert_eq!(scope(m).matches(event, opened), Poll::Pending);
            // Repeated receipt of the same owned event must not charge it again
            // or restart proof work. Other events retain their place in the page.
            for _ in 0..4 {
                assert!(scope(m).admit(event, usize::MAX));
                assert!(scope(m).waiting_for_other_replay(&[73; 32]));
                assert!(!scope(m).admit([73; 32], 1));
            }
            assert!(!m
                .continue_public_inbox_until(
                    &f.f.wallet,
                    f.f.now,
                    crate::elapsed::Deadline::expired()
                )
                .unwrap());
            for _ in 1..components {
                assert!(m.public_inbox_continuation_ready());
                assert!(m
                    .continue_public_inbox_until(&f.f.wallet, f.f.now, end)
                    .unwrap());
                assert_eq!(scope(m).matches(event, opened), Poll::Pending);
                assert_eq!(m.ledger.fixed_test_journal().journal_bytes(), journal);
            }
            assert!(m
                .continue_public_inbox_until(&f.f.wallet, f.f.now, end)
                .unwrap());
            assert_eq!(scope(m).matches(event, opened), Poll::Ready(expected));
            assert!(!scope(m).wants(&event));
        }
        assert!(
            !scope(m).admit([73; 32], 1),
            "exactly two unique events consumed the budget"
        );
        assert_eq!(m.ledger.fixed_test_journal().journal_bytes(), journal);
        assert!(m.ledger.exact_authorization(&f.f.txid).unwrap().is_none());
        assert!(capture.entries().is_empty());
    }
}

#[test]
fn tally_repair_approval_drops_partial_work_at_expiry_or_signing_handoff() {
    for musig in [false, true] {
        for expired in [false, true] {
            let mut f = restored_two_inputs(musig);
            let original = start(&mut f);
            let m = &mut f.f.members[1];
            let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
            let journal = m.ledger.fixed_test_journal().journal_bytes();
            let event = [74; 32];
            assert!(scope(m).admit(event, 100));
            assert_eq!(scope(m).matches(event, &original), Poll::Pending);
            assert!(m
                .continue_public_inbox_until(
                    &f.f.wallet,
                    f.f.now,
                    crate::elapsed::Deadline::after(Duration::from_secs(20)).unwrap()
                )
                .unwrap());
            assert_eq!(scope(m).matches(event, &original), Poll::Pending);
            if expired {
                m.tally_test_expire_repair();
                assert_eq!(scope(m).matches(event, &original), Poll::Ready(false));
                m.tally_repair_turn(&f.f.wallet, f.f.now, None).unwrap();
            } else {
                m.tally_interrupt_repair();
            }
            assert!(m.tally.as_ref().unwrap().repair.active.is_none());
            assert!(!m
                .continue_public_inbox_until(
                    &f.f.wallet,
                    f.f.now,
                    crate::elapsed::Deadline::after(Duration::from_secs(20)).unwrap()
                )
                .unwrap());
            assert_eq!(
                m.tally_repair_status(&f.f.txid).unwrap().state,
                crate::table::member::TallyRepairState::Incomplete
            );
            assert_eq!(m.ledger.fixed_test_journal().journal_bytes(), journal);
            assert!(capture.entries().is_empty());
        }
    }
}
