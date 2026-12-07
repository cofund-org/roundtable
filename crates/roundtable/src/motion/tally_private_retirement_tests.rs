//! Local resource retirement around the public save boundary, with the original
//! signer still alive. These are native journal/private-gate schedules, not an
//! application reset command or an owner-disconnection substitute.
use super::*;

fn fixture(scheme: Scheme) -> Fixture {
    let (n, t) = if scheme == Scheme::Musig2 {
        (2, 2)
    } else {
        (3, 2)
    };
    Fixture::new(scheme, n, t, 2)
}

fn retire(f: &Fixture, id: [u8; 32]) {
    let before = f.ledger.borrow().fixed_act(id).unwrap();
    for binding in &before.tally.as_ref().unwrap().bindings {
        f.owner
            .retire(&mut f.ledger.borrow_mut(), &f.marker, binding.header)
            .unwrap();
        assert!(f.ledger.borrow().tally_supply().unwrap().windows[&binding.header].retired);
    }
    assert!(f.owner.authority().is_current());
    let after = f.ledger.borrow().fixed_act(id).unwrap();
    assert_eq!(after.plan, before.plan);
    assert_eq!(after.tally, before.tally);
    assert!(
        !f.ledger
            .borrow()
            .tally_private_read(id)
            .unwrap()
            .current(&f.ledger.borrow())
            .unwrap()
            .resources_live
    );
}

fn compute_at(
    f: &Fixture,
    private: &mut tally_signing::Private<Link>,
    ordinal: usize,
) -> tally_signing::Computed {
    let domain = f.domain();
    let source = factory(&f.rig, 1);
    let view = chain_view(100, &[100]);
    for _ in 0..ordinal {
        assert!(private
            .step(
                &mut f.ledger.borrow_mut(),
                &f.checked,
                Signer {
                    source: &source,
                    domain: &domain
                },
                &view
            )
            .unwrap()
            .is_none());
    }
    let entered = private
        .enter(&mut f.ledger.borrow_mut(), &f.checked, &view)
        .unwrap();
    private
        .compute(
            &f.ledger.borrow(),
            &f.checked,
            Signer {
                source: &source,
                domain: &domain,
            },
            &view,
            entered,
        )
        .unwrap()
}

fn assert_saved(f: &Fixture, id: [u8; 32], count: usize, complete: bool) {
    let act = f.ledger.borrow().fixed_act(id).unwrap();
    let state = act.tally.as_ref().unwrap();
    assert_eq!(usize::from(state.entered), count);
    assert_eq!(state.saved.len(), count);
    assert_eq!(state.complete(), complete);
    let recovered = tally_signing::recover_complete(
        &mut f.ledger.borrow_mut(),
        &f.checked,
        1,
        &act.plan.groups,
    )
    .unwrap();
    assert_eq!(recovered.is_some(), complete);
    assert_eq!(f.ledger.borrow().fixed_act(id).unwrap().tally, act.tally);
}

#[test]
fn tally_private_local_retirement_after_compute_preserves_exact_save_both_schemes() {
    for scheme in [Scheme::Musig2, Scheme::Frost] {
        for last in [false, true] {
            let f = fixture(scheme);
            let (_writer, mut private) = f.confirmed_private().unwrap();
            let id = f
                .checked
                .plan(1, &own_groups(&f.checked, 1))
                .unwrap()
                .id()
                .unwrap();
            let before = f.ledger.borrow().fixed_act(id).unwrap();
            let count = before.tally.as_ref().unwrap().components.len();
            assert!(count > 1);
            let ordinal = if last { count - 1 } else { 0 };
            let capture = private_entry_observer::Capture::start();
            let computed = compute_at(&f, &mut private, ordinal);
            assert_eq!(capture.entries().len(), ordinal + 1);
            assert_eq!(
                f.ledger
                    .borrow()
                    .fixed_act(id)
                    .unwrap()
                    .tally
                    .unwrap()
                    .saved
                    .len(),
                ordinal
            );
            retire(&f, id);
            let pending = private
                .prepare_save(&mut f.ledger.borrow_mut(), computed)
                .unwrap();
            private
                .complete_save(&mut f.ledger.borrow_mut(), &f.checked, pending.write())
                .unwrap();
            assert_saved(&f, id, ordinal + 1, last);
            let saved = f.ledger.borrow().fixed_act(id).unwrap();
            assert_eq!(saved.plan, before.plan);
            assert_eq!(
                saved.tally.as_ref().unwrap().bindings,
                before.tally.unwrap().bindings
            );
            let domain = f.domain();
            assert!(private
                .step(
                    &mut f.ledger.borrow_mut(),
                    &f.checked,
                    Signer {
                        source: &factory(&f.rig, 1),
                        domain: &domain
                    },
                    &chain_view(100, &[100])
                )
                .is_err());
            assert_eq!(capture.entries().len(), ordinal + 1);
            drop(private);
            let f = f.reopen(None, None);
            assert_saved(&f, id, ordinal + 1, last);
            assert_eq!(f.ledger.borrow().fixed_act(id).unwrap().tally, saved.tally);
            assert_eq!(capture.entries().len(), ordinal + 1);
            let root = f.layout.database.parent().unwrap().to_owned();
            drop(f);
            std::fs::remove_dir_all(root).unwrap();
        }
    }
}

#[test]
fn tally_private_local_retirement_failed_save_recovers_exact_output_both_schemes() {
    for scheme in [Scheme::Musig2, Scheme::Frost] {
        for after_write in [false, true] {
            for last in [false, true] {
                let f = fixture(scheme);
                let (_writer, mut private) = f.confirmed_private().unwrap();
                let id = f
                    .checked
                    .plan(1, &own_groups(&f.checked, 1))
                    .unwrap()
                    .id()
                    .unwrap();
                let before = f.ledger.borrow().fixed_act(id).unwrap();
                let count = before.tally.as_ref().unwrap().components.len();
                assert!(count > 1);
                let ordinal = if last { count - 1 } else { 0 };
                let capture = private_entry_observer::Capture::start();
                let computed = compute_at(&f, &mut private, ordinal);
                retire(&f, id);
                let pending = private
                    .prepare_save(&mut f.ledger.borrow_mut(), computed)
                    .unwrap();
                let withheld = f.layout.log.with_extension("withheld");
                if !after_write {
                    std::fs::rename(&f.layout.log, &withheld).unwrap();
                }
                let written = pending.write();
                if after_write {
                    f.ledger.borrow().require_reopen();
                } else {
                    std::fs::rename(&withheld, &f.layout.log).unwrap();
                }
                assert!(private
                    .complete_save(&mut f.ledger.borrow_mut(), &f.checked, written)
                    .is_err());
                let public = private.take_public_completion().unwrap();
                assert!(public
                    .reconcile(&mut f.ledger.borrow_mut(), &f.checked)
                    .is_err());
                drop(private);
                let f = f.reopen(None, None);
                assert_eq!(
                    f.ledger
                        .borrow()
                        .fixed_act(id)
                        .unwrap()
                        .tally
                        .unwrap()
                        .saved
                        .len(),
                    ordinal + usize::from(after_write)
                );
                assert_eq!(
                    public
                        .reconcile(&mut f.ledger.borrow_mut(), &f.checked)
                        .unwrap()
                        .is_some(),
                    last
                );
                let saved = f.ledger.borrow().fixed_act(id).unwrap();
                assert_eq!(saved.plan, before.plan);
                assert_saved(&f, id, ordinal + 1, last);
                assert_eq!(
                    public
                        .reconcile(&mut f.ledger.borrow_mut(), &f.checked)
                        .unwrap()
                        .is_some(),
                    last
                );
                assert_eq!(f.ledger.borrow().fixed_act(id).unwrap().tally, saved.tally);
                for binding in &saved.tally.as_ref().unwrap().bindings {
                    assert!(
                        f.ledger.borrow().tally_supply().unwrap().windows[&binding.header].retired
                    );
                }
                assert_eq!(capture.entries().len(), ordinal + 1);
                let root = f.layout.database.parent().unwrap().to_owned();
                drop(f);
                std::fs::remove_dir_all(root).unwrap();
            }
        }
    }
}

#[test]
fn tally_private_local_retirement_cannot_overtake_invoked_save_both_schemes() {
    for scheme in [Scheme::Musig2, Scheme::Frost] {
        let f = fixture(scheme);
        let (_writer, mut private) = f.confirmed_private().unwrap();
        let id = f
            .checked
            .plan(1, &own_groups(&f.checked, 1))
            .unwrap()
            .id()
            .unwrap();
        let before = f.ledger.borrow().fixed_act(id).unwrap();
        let capture = private_entry_observer::Capture::start();
        let computed = compute_at(&f, &mut private, 0);
        let pending = private
            .prepare_save(&mut f.ledger.borrow_mut(), computed)
            .unwrap();
        let (lane, observed, release) =
            crate::store::orderings::journal_worker::Reservation::gated();
        let mut flight = pending.dispatch(lane);
        observed
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap();
        for _ in 0..3 {
            assert!(flight.poll().is_pending());
            assert!(matches!(
                f.owner.prepare_retirement(
                    &mut f.ledger.borrow_mut(),
                    &f.marker,
                    before.tally.as_ref().unwrap().bindings[0].header
                ),
                Err(crate::table::tally_supply::Error::Storage(
                    crate::store::LedgerError::Pending
                ))
            ));
        }
        assert_eq!(capture.entries().len(), 1);
        release.send(()).unwrap();
        let (written, _lane) = complete_worker(|| flight.poll());
        private
            .complete_save(&mut f.ledger.borrow_mut(), &f.checked, written)
            .unwrap();
        assert_saved(&f, id, 1, false);
        retire(&f, id);
        let domain = f.domain();
        assert!(private
            .step(
                &mut f.ledger.borrow_mut(),
                &f.checked,
                Signer {
                    source: &factory(&f.rig, 1),
                    domain: &domain
                },
                &chain_view(100, &[100])
            )
            .is_err());
        assert_saved(&f, id, 1, false);
        assert_eq!(capture.entries().len(), 1);
        let root = f.layout.database.parent().unwrap().to_owned();
        drop(private);
        drop(f);
        std::fs::remove_dir_all(root).unwrap();
    }
}
