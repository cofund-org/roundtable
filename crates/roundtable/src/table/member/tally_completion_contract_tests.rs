//! Real Member continuations after revocation, including a late durable receipt.
//! Two inputs ensure that stopping the next private call is observable in both schemes.
use super::*;
use crate::motion::signing_context::{private_entry_observer, Checked};
use crate::store::orderings::journal_worker;

fn ready(musig: bool) -> (ApprovalFixture<CrashWallet>, Checked, [u8; 32]) {
    let (members, layouts, wallet, psbt) = setup_mode(musig);
    let (wallet, psbt) = readiness_capacity_tests::two_inputs(wallet, psbt);
    ready_storage_completion_fixture_from(approval_fixture_from_setup(
        (members, layouts, wallet, psbt),
        None,
    ))
}

fn receipt_ready(member: &mut Member) {
    let until = Instant::now() + Duration::from_secs(3);
    while member.tally_storage_completion_ready() != Some(true) {
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(
        member.storage_pending(),
        "readiness must not adopt the receipt"
    );
}

fn complete_component(member: &mut Member, checked: &Checked) {
    let (lane, observed, release) = journal_worker::Reservation::gated();
    sample(member, 150);
    member.tally_test_begin_entry(checked, lane);
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    release.send(()).unwrap();
    drain_storage(member).unwrap();
    sample(member, 150);
    member.tally_test_compute_save(checked).unwrap();
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    release.send(()).unwrap();
    drain_storage(member).unwrap();
}

#[test]
fn tally_member_revoked_entry_adopts_only_original_fact_both_schemes() {
    for musig in [false, true] {
        for after_write in [false, true] {
            let (mut f, checked, id) = ready(musig);
            let capture = private_entry_observer::Capture::start();
            let member = &mut f.members[1];
            let original = member.ledger.fixed_act(id).unwrap();
            assert!(original.tally.as_ref().unwrap().components.len() >= 2);
            let (lane, observed, release) = journal_worker::Reservation::gated();
            member.tally_test_begin_entry(&checked, lane);
            observed.recv_timeout(Duration::from_secs(2)).unwrap();
            if after_write {
                release.send(()).unwrap();
                receipt_ready(member);
            }
            assert!(capture.entries().is_empty());
            member.clear_tally_chain();
            member.set_transport_authority(Authority::adopted());
            assert!(!member.tally_test_private_ready());
            if !after_write {
                assert!(!member.poll_tally_storage_completion().unwrap());
                release.send(()).unwrap();
            }
            drain_storage(member).unwrap();
            let saved = member.ledger.fixed_act(id).unwrap();
            assert_eq!(saved.plan, original.plan);
            assert_eq!(saved.tally.as_ref().unwrap().entered, 1);
            assert!(saved.tally.as_ref().unwrap().saved.is_empty());
            let bytes = member.ledger.fixed_test_journal().journal_bytes();
            for _ in 0..3 {
                assert!(member.poll_tally_storage_completion().unwrap());
                sample(member, 150);
                assert!(member.tally_test_compute_save(&checked).is_err());
                assert_eq!(member.ledger.fixed_act(id).unwrap(), saved);
                assert_eq!(member.ledger.fixed_test_journal().journal_bytes(), bytes);
                assert!(capture.entries().is_empty());
            }
            eprintln!("revoked entry: musig={musig}, receipt_ready={after_write}, calls=0");
            drop(f.members);
            for layout in f.layouts {
                std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
            }
        }
    }
}

#[test]
fn tally_member_revoked_save_preserves_partial_and_complete_vectors_both_schemes() {
    for musig in [false, true] {
        for last in [false, true] {
            for after_write in [false, true] {
                let (mut f, checked, id) = ready(musig);
                let capture = private_entry_observer::Capture::start();
                let member = &mut f.members[1];
                let original = member.ledger.fixed_act(id).unwrap();
                let components = original.tally.as_ref().unwrap().components.len();
                assert!(components >= 2);
                let ordinal = if last { components - 1 } else { 0 };
                for _ in 0..ordinal {
                    complete_component(member, &checked);
                }
                let (lane, observed, release) = journal_worker::Reservation::gated();
                sample(member, 150);
                member.tally_test_begin_entry(&checked, lane);
                observed.recv_timeout(Duration::from_secs(2)).unwrap();
                release.send(()).unwrap();
                drain_storage(member).unwrap();
                sample(member, 150);
                member.tally_test_compute_save(&checked).unwrap();
                observed.recv_timeout(Duration::from_secs(2)).unwrap();
                assert_eq!(capture.entries().len(), ordinal + 1);
                if after_write {
                    release.send(()).unwrap();
                    receipt_ready(member);
                }
                member.clear_tally_chain();
                member.set_transport_authority(Authority::adopted());
                if !after_write {
                    assert!(!member.poll_tally_storage_completion().unwrap());
                    release.send(()).unwrap();
                }
                drain_storage(member).unwrap();
                let saved = member.ledger.fixed_act(id).unwrap();
                let state = saved.tally.as_ref().unwrap();
                assert_eq!(saved.plan, original.plan);
                assert_eq!(usize::from(state.entered), ordinal + 1);
                assert_eq!(state.saved.len(), ordinal + 1);
                assert_eq!(state.complete(), last);
                assert!(!member.tally_test_private_ready());
                let bytes = member.ledger.fixed_test_journal().journal_bytes();
                for _ in 0..3 {
                    assert!(member.poll_tally_storage_completion().unwrap());
                    sample(member, 150);
                    assert!(member.tally_test_compute_save(&checked).is_err());
                    assert_eq!(member.ledger.fixed_act(id).unwrap(), saved);
                    assert_eq!(member.ledger.fixed_test_journal().journal_bytes(), bytes);
                }
                member.clear_tally_chain();
                member.frost_share = None;
                let groups = &original.plan.groups;
                if last {
                    // Recovery through the production asynchronous Member path
                    // needs neither the retired signer nor a chain observation.
                    // It checks one saved partial per turn and starts the
                    // write only after the last one.
                    for checked_partials in 1..=components {
                        assert!(member
                            .tally_approval(&checked, groups, f.now)
                            .unwrap()
                            .is_none());
                        assert_eq!(
                            member.tally_test_public_approval_pending(),
                            checked_partials == components
                        );
                    }
                    drain_storage(member).unwrap();
                    let recovered = member
                        .tally_approval(&checked, groups, f.now)
                        .unwrap()
                        .unwrap();
                    for _ in 0..3 {
                        assert_eq!(
                            member.tally_approval(&checked, groups, f.now).unwrap(),
                            Some(recovered.clone())
                        );
                    }
                    assert!(recovered.result.is_some());
                } else {
                    assert!(matches!(
                        crate::table::tally_signing::inspect_complete(
                            &member.ledger,
                            &checked,
                            1,
                            groups
                        )
                        .unwrap(),
                        crate::table::tally_signing::Recovery::Incomplete
                    ));
                    assert!(!member.tally_test_public_approval_pending());
                }
                let entries = capture.entries();
                assert_eq!(entries.len(), ordinal + 1);
                assert_eq!(
                    entries.iter().copied().collect::<BTreeSet<_>>().len(),
                    entries.len()
                );
                assert_eq!(member.ledger.fixed_act(id).unwrap().tally, saved.tally);
                eprintln!("revoked save: musig={musig}, last={last}, receipt_ready={after_write}, calls={}, components={components}", entries.len());
                drop(f.members);
                for layout in f.layouts {
                    std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
                }
            }
        }
    }
}

#[test]
fn tally_member_completion_prefetches_only_ciphertext_both_schemes() {
    use crate::store::orderings::nonce_domain_read::Reader;
    for musig in [false, true] {
        let (mut f, checked, id) = ready(musig);
        let capture = private_entry_observer::Capture::start();
        let member = &mut f.members[1];
        let original = member.ledger.fixed_act(id).unwrap();
        let original_state = original.tally.as_ref().unwrap();
        let components = original_state.components.len();
        assert!(components >= 2);
        member.ledger.musig2_chain_checked(f.txid, true);
        for ordinal in 0..components {
            let (lane, written, release_write) = journal_worker::Reservation::gated();
            sample(member, 150);
            let component = Some((id, ordinal.try_into().unwrap()));
            assert_eq!(member.tally_signing_component(), component);
            member.tally_test_begin_entry(&checked, lane);
            assert_eq!(member.tally_signing_component(), None);
            written.recv_timeout(Duration::from_secs(2)).unwrap();
            let (reader, reading, release_read) = Reader::gated();
            member.tally_test_material_reader_at(id, 3, ordinal.try_into().unwrap(), reader);
            release_write.send(()).unwrap();
            receipt_ready(member);
            assert!(
                !member.poll_tally_storage_completion().unwrap(),
                "receipt adoption must start the next ciphertext read"
            );
            reading.recv_timeout(Duration::from_secs(2)).unwrap();
            let entered = member.ledger.fixed_act(id).unwrap();
            assert_eq!(entered.plan, original.plan);
            assert_eq!(
                usize::from(entered.tally.as_ref().unwrap().entered),
                ordinal + 1
            );
            assert_eq!(entered.tally.as_ref().unwrap().saved.len(), ordinal);
            assert_eq!(capture.entries().len(), ordinal);
            // The held encrypted read cannot run private code or consume the
            // original Entered receipt, even when polled repeatedly.
            for _ in 0..3 {
                assert!(!member.poll_tally_storage_completion().unwrap());
                assert_eq!(member.ledger.fixed_act(id).unwrap(), entered);
                assert_eq!(capture.entries().len(), ordinal);
            }
            assert_eq!(member.tally_signing_component(), None);
            release_read.send(()).unwrap();
            drain_storage(member).unwrap();
            assert_eq!(member.tally_signing_component(), component);
            assert_eq!(capture.entries().len(), ordinal);
            sample(member, 150);
            member.tally_test_compute_save(&checked).unwrap();
            assert_eq!(member.tally_signing_component(), None);
            written.recv_timeout(Duration::from_secs(2)).unwrap();
            assert_eq!(capture.entries().len(), ordinal + 1);
            let next = if ordinal + 1 < components {
                let (reader, reading, release_read) = Reader::gated();
                member.tally_test_material_reader_at(
                    id,
                    2,
                    (ordinal + 1).try_into().unwrap(),
                    reader,
                );
                Some((reading, release_read))
            } else {
                None
            };
            release_write.send(()).unwrap();
            receipt_ready(member);
            let settled = member.poll_tally_storage_completion().unwrap();
            let saved = member.ledger.fixed_act(id).unwrap();
            let state = saved.tally.as_ref().unwrap();
            assert_eq!(saved.plan, original.plan);
            assert_eq!(
                (state.runtime, state.attempt, state.confirmed),
                (
                    original_state.runtime,
                    original_state.attempt,
                    original_state.confirmed
                )
            );
            assert_eq!(state.bindings, original_state.bindings);
            assert_eq!(usize::from(state.entered), ordinal + 1);
            assert_eq!(state.saved.len(), ordinal + 1);
            assert_eq!(capture.entries().len(), ordinal + 1);
            if let Some((reading, release_read)) = next {
                assert!(
                    !settled,
                    "nonfinal Save must queue only the next encrypted read"
                );
                reading.recv_timeout(Duration::from_secs(2)).unwrap();
                for _ in 0..3 {
                    assert!(!member.poll_tally_storage_completion().unwrap());
                    assert_eq!(member.ledger.fixed_act(id).unwrap(), saved);
                    assert_eq!(capture.entries().len(), ordinal + 1);
                }
                release_read.send(()).unwrap();
                drain_storage(member).unwrap();
            } else {
                assert!(settled, "final Save must not start another domain read");
                assert!(member.tally_storage_completion_ready().is_none());
                assert!(!member.tally_test_private_ready());
                assert!(state.complete());
            }
        }
        assert_eq!(member.tally_signing_component(), None);
        let entries = capture.entries();
        assert_eq!(entries.len(), components);
        assert_eq!(
            entries.iter().copied().collect::<BTreeSet<_>>().len(),
            components
        );
        drop(f.members);
        for layout in f.layouts {
            std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
        }
    }
}

#[test]
fn tally_member_completion_prefetch_refuses_expiry_and_revocation_both_schemes() {
    for musig in [false, true] {
        for after_save in [false, true] {
            for revoke in [false, true] {
                let (mut f, checked, id) = ready(musig);
                let capture = private_entry_observer::Capture::start();
                let member = &mut f.members[1];
                let original = member.ledger.fixed_act(id).unwrap();
                let original_state = original.tally.as_ref().unwrap();
                assert!(original_state.components.len() >= 2);
                let (lane, written, release) = journal_worker::Reservation::gated();
                sample(member, 150);
                member.tally_test_begin_entry(&checked, lane);
                written.recv_timeout(Duration::from_secs(2)).unwrap();
                if after_save {
                    release.send(()).unwrap();
                    drain_storage(member).unwrap();
                    sample(member, 150);
                    member.tally_test_compute_save(&checked).unwrap();
                    written.recv_timeout(Duration::from_secs(2)).unwrap();
                }
                release.send(()).unwrap();
                receipt_ready(member);
                if revoke {
                    member.set_transport_authority(Authority::adopted());
                } else {
                    member.tally_test_expire_private_confirmation();
                }
                assert!(member.poll_tally_storage_completion().unwrap());
                assert!(
                    member.tally_storage_completion_ready().is_none(),
                    "closed confirmation must not queue the next ciphertext read"
                );
                assert_eq!(member.tally_signing_component(), None);
                let adopted = member.ledger.fixed_act(id).unwrap();
                let state = adopted.tally.as_ref().unwrap();
                assert_eq!(adopted.plan, original.plan);
                assert_eq!(
                    (state.runtime, state.attempt, state.confirmed),
                    (
                        original_state.runtime,
                        original_state.attempt,
                        original_state.confirmed
                    )
                );
                assert_eq!(state.bindings, original_state.bindings);
                assert_eq!(state.entered, 1);
                assert_eq!(state.saved.len(), usize::from(after_save));
                assert!(!state.complete());
                assert_eq!(capture.entries().len(), usize::from(after_save));
                for _ in 0..3 {
                    assert!(member.poll_tally_storage_completion().unwrap());
                    assert!(member.tally_storage_completion_ready().is_none());
                    assert_eq!(member.ledger.fixed_act(id).unwrap(), adopted);
                    assert_eq!(capture.entries().len(), usize::from(after_save));
                }
                drop(f.members);
                for layout in f.layouts {
                    std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
                }
            }
        }
    }
}

#[test]
fn tally_member_completion_prefetch_capacity_retains_original_lane_both_schemes() {
    use crate::store::orderings::nonce_domain_read::Reader;
    for musig in [false, true] {
        for after_save in [false, true] {
            let (mut f, checked, id) = ready(musig);
            let capture = private_entry_observer::Capture::start();
            let member = &mut f.members[1];
            let original = member.ledger.fixed_act(id).unwrap();
            let (lane, written, release) = journal_worker::Reservation::gated();
            sample(member, 150);
            member.tally_test_begin_entry(&checked, lane);
            written.recv_timeout(Duration::from_secs(2)).unwrap();
            if after_save {
                release.send(()).unwrap();
                drain_storage(member).unwrap();
                sample(member, 150);
                member.tally_test_compute_save(&checked).unwrap();
                written.recv_timeout(Duration::from_secs(2)).unwrap();
            }
            let mut readers = Vec::new();
            loop {
                match Reader::new() {
                    Ok(reader) => readers.push(reader),
                    Err(LedgerError::Capacity) => break,
                    Err(cause) => panic!("unexpected read reservation failure: {cause:?}"),
                }
            }
            assert!(!readers.is_empty());
            release.send(()).unwrap();
            receipt_ready(member);
            assert!(member.poll_tally_storage_completion().unwrap());
            assert!(member.tally_storage_completion_ready().is_none());
            let adopted = member.ledger.fixed_act(id).unwrap();
            let state = adopted.tally.as_ref().unwrap();
            assert_eq!(state.entered, 1);
            assert_eq!(state.saved.len(), usize::from(after_save));
            for _ in 0..3 {
                assert!(member.poll_tally_storage_completion().unwrap());
                assert_eq!(member.ledger.fixed_act(id).unwrap(), adopted);
                assert_eq!(capture.entries().len(), usize::from(after_save));
            }
            drop(readers);
            // Dropping the channel releases its slot on the worker. Wait for
            // actual capacity and transfer that reservation, not a guessed delay.
            let until = Instant::now() + Duration::from_secs(3);
            let reader = loop {
                match Reader::new() {
                    Ok(reader) => break reader,
                    Err(LedgerError::Capacity) => {
                        assert!(Instant::now() < until);
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Err(cause) => panic!("unexpected read reservation failure: {cause:?}"),
                }
            };
            member.tally_test_material_reader_at(
                id,
                if after_save { 2 } else { 3 },
                u8::from(after_save),
                reader,
            );
            if after_save {
                complete_component(member, &checked);
            } else {
                sample(member, 150);
                member.tally_test_compute_save(&checked).unwrap();
                written.recv_timeout(Duration::from_secs(2)).unwrap();
                release.send(()).unwrap();
                drain_storage(member).unwrap();
            }
            let resumed = member.ledger.fixed_act(id).unwrap();
            let state = resumed.tally.as_ref().unwrap();
            let before = original.tally.as_ref().unwrap();
            assert_eq!(resumed.plan, original.plan);
            assert_eq!(
                (state.runtime, state.attempt, state.confirmed),
                (before.runtime, before.attempt, before.confirmed)
            );
            assert_eq!(state.bindings, before.bindings);
            assert_eq!(usize::from(state.entered), 1 + usize::from(after_save));
            assert_eq!(state.saved.len(), 1 + usize::from(after_save));
            assert_eq!(capture.entries().len(), 1 + usize::from(after_save));
            assert_eq!(
                capture
                    .entries()
                    .iter()
                    .copied()
                    .collect::<BTreeSet<_>>()
                    .len(),
                capture.entries().len()
            );
            drop(f.members);
            for layout in f.layouts {
                std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
            }
        }
    }
}

#[test]
fn tally_member_completion_prefetch_read_failure_preserves_receipts_both_schemes() {
    use crate::store::orderings::nonce_domain_read::Reader;
    for musig in [false, true] {
        for after_save in [false, true] {
            for missing in [false, true] {
                let (mut f, checked, id) = ready(musig);
                let capture = private_entry_observer::Capture::start();
                let member = &mut f.members[1];
                let (lane, written, release_write) = journal_worker::Reservation::gated();
                sample(member, 150);
                member.tally_test_begin_entry(&checked, lane);
                written.recv_timeout(Duration::from_secs(2)).unwrap();
                if after_save {
                    release_write.send(()).unwrap();
                    drain_storage(member).unwrap();
                    sample(member, 150);
                    member.tally_test_compute_save(&checked).unwrap();
                    written.recv_timeout(Duration::from_secs(2)).unwrap();
                }
                let (reader, reading, release_read) = Reader::gated();
                member.tally_test_material_reader_at(
                    id,
                    if after_save { 2 } else { 3 },
                    u8::from(after_save),
                    reader,
                );
                release_write.send(()).unwrap();
                receipt_ready(member);
                assert!(!member.poll_tally_storage_completion().unwrap());
                reading.recv_timeout(Duration::from_secs(2)).unwrap();
                let adopted = member.ledger.fixed_act(id).unwrap();
                assert_eq!(adopted.tally.as_ref().unwrap().entered, 1);
                assert_eq!(
                    adopted.tally.as_ref().unwrap().saved.len(),
                    usize::from(after_save)
                );
                let domains = member.ledger.fixed_test_journal().nonce_domains;
                assert!(!domains.domains.is_empty());
                for domain in domains.domains.values() {
                    let path = f.layouts[1]
                        .signing
                        .join("objects")
                        .join(crate::socket::event::lower_hex(&domain.sealed.digest));
                    if missing {
                        std::fs::remove_file(path).unwrap();
                    } else {
                        std::fs::write(path, vec![0; domain.sealed.length as usize]).unwrap();
                    }
                }
                release_read.send(()).unwrap();
                assert!(drain_storage(member).is_err());
                assert!(member.tally_storage_completion_ready().is_none());
                assert!(!member.tally_test_private_ready());
                for _ in 0..3 {
                    assert!(member.poll_tally_storage_completion().unwrap());
                    sample(member, 150);
                    assert!(member.tally_test_compute_save(&checked).is_err());
                    assert_eq!(member.ledger.fixed_act(id).unwrap(), adopted);
                    assert_eq!(capture.entries().len(), usize::from(after_save));
                }
                drop(f.members);
                for layout in f.layouts {
                    std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
                }
            }
        }
    }
}
