//! Local supply retirement must fence a still-live private continuation. This
//! deliberately keeps the signer/transport authority alive, unlike owner-close
//! tests. The actual maintenance path records retirement; no SQL is edited.
use super::*;

fn ready(
    musig: bool,
) -> (
    ApprovalFixture,
    crate::motion::signing_context::Checked,
    [u8; 32],
) {
    ready_storage_completion_fixture_from(approval_fixture_from_setup(
        setup_profile(if musig { 3 } else { 2 }, 3, musig),
        None,
    ))
}

fn retire_bound_resource(member: &mut Member, id: [u8; 32]) {
    let binding = member.ledger.fixed_act(id).unwrap().tally.unwrap().bindings[0].clone();
    let private_ready = member.tally_test_private_ready();
    let marker = crate::table::nonce_marker::installed().unwrap();
    let maintenance = crate::table::tally_supply::Owner::new(&mut OsEntropy).unwrap();
    maintenance
        .retire(&mut member.ledger, marker.as_ref(), binding.header)
        .unwrap();
    assert!(member.ledger.tally_supply().unwrap().windows[&binding.header].retired);
    // Open claims keep their journal allocation until the work is closed. Its
    // survival must not be confused with permission for further private calls.
    assert!(member
        .ledger
        .nonce_windows()
        .unwrap()
        .windows
        .contains_key(&binding.allocation));
    assert_eq!(member.tally_test_private_ready(), private_ready);
}

fn assert_unchanged(
    ledger: &Ledger,
    id: [u8; 32],
    before: &crate::store::fixed_acts::Act,
    entered: u8,
) {
    let after = ledger.fixed_act(id).unwrap();
    assert_eq!(after.plan, before.plan);
    assert_eq!(
        after.tally.as_ref().unwrap().bindings,
        before.tally.as_ref().unwrap().bindings
    );
    assert_eq!(after.tally.as_ref().unwrap().entered, entered);
    assert!(after.tally.as_ref().unwrap().saved.is_empty());
    assert!(after.result.is_none());
}

fn before_entry(musig: bool) {
    let (mut f, checked, id) = ready(musig);
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let m = &mut f.members[1];
    let before = m.ledger.fixed_act(id).unwrap();
    let consent = m.ledger.exact_authorization(&f.txid).unwrap();
    assert!(consent.is_some());
    retire_bound_resource(m, id);
    let groups = before.plan.groups.clone();
    let mut refused = false;
    for _ in 0..10 {
        sample(m, 150);
        if m.tally_approval(&checked, &groups, f.now).is_err() {
            refused = true;
            break;
        }
        drain_storage(m).unwrap();
        if m.ledger.fixed_act(id).unwrap().tally.unwrap().entered != 0 {
            break;
        }
    }
    assert_unchanged(&m.ledger, id, &before, 0);
    assert!(
        refused,
        "durably retired local supply must refuse before Entering"
    );
    assert_eq!(m.ledger.exact_authorization(&f.txid).unwrap(), consent);
    assert!(capture.entries().is_empty());
    drop(f.members);
    for layout in f.layouts {
        std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
    }
}

fn after_entry(musig: bool) {
    let (mut f, checked, id) = ready(musig);
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let m = &mut f.members[1];
    let before = m.ledger.fixed_act(id).unwrap();
    m.tally_test_begin_entry(
        &checked,
        crate::store::orderings::journal_worker::Reservation::new().unwrap(),
    );
    drain_storage(m).unwrap();
    assert_unchanged(&m.ledger, id, &before, 1);
    retire_bound_resource(m, id);
    sample(m, 150);
    let result = m.tally_test_compute_save(&checked);
    if result.is_ok() {
        drain_storage(m).unwrap();
    }
    assert_eq!(
        capture.entries().len(),
        0,
        "retirement after durable entry must prevent the scalar call; result={result:?}"
    );
    assert!(result.is_err());
    assert_unchanged(&m.ledger, id, &before, 1);
    assert!(capture.entries().is_empty());
    // A consumed/refused continuation cannot be made live by another call.
    sample(m, 150);
    assert!(m.tally_test_compute_save(&checked).is_err());
    assert!(capture.entries().is_empty());
    drop(f.members);
    for layout in f.layouts {
        std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
    }
}

#[test]
fn tally_local_retirement_before_entry_frost() {
    before_entry(false);
}
#[test]
fn tally_local_retirement_before_entry_musig2() {
    before_entry(true);
}
#[test]
fn tally_local_retirement_after_entry_frost() {
    after_entry(false);
}
#[test]
fn tally_local_retirement_after_entry_musig2() {
    after_entry(true);
}

#[test]
fn tally_local_retirement_before_reservation_consumption_both_schemes() {
    for musig in [false, true] {
        let (mut f, id) = claim_tests::prepared_from(
            approval_fixture_from_setup(setup_profile(if musig { 3 } else { 2 }, 3, musig), None),
            None,
        );
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let m = &mut f.members[1];
        let before = m.ledger.fixed_act(id).unwrap();
        assert!(m.tally_test_reservation_pending());
        retire_bound_resource(m, id);
        assert!(drain_storage(m).is_err());
        // The competing maintenance invalidates the original pinned claim
        // revision. Honor the adapter's reopen refusal before inspecting it.
        assert!(matches!(
            m.ledger.fixed_act(id),
            Err(LedgerError::ReopenRequired)
        ));
        drop(f.members);
        let reopened = Ledger::open(&f.layouts[1], &mut OsEntropy).unwrap();
        assert_unchanged(&reopened, id, &before, 0);
        let windows = reopened.nonce_windows().unwrap();
        for binding in &before.tally.as_ref().unwrap().bindings {
            assert!(windows.windows[&binding.allocation].claims.is_empty());
        }
        assert!(capture.entries().is_empty());
        drop(reopened);
        for layout in f.layouts {
            std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
        }
    }
}

#[test]
fn tally_local_retirement_between_frost_components_keeps_only_saved_output() {
    // The 3-of-5 fixture includes several groups in this author's vector.
    let (mut f, checked, id) = ready_storage_completion_fixture();
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let m = &mut f.members[1];
    assert!(
        m.ledger
            .fixed_act(id)
            .unwrap()
            .tally
            .unwrap()
            .components
            .len()
            > 1
    );
    m.tally_test_begin_entry(
        &checked,
        crate::store::orderings::journal_worker::Reservation::new().unwrap(),
    );
    drain_storage(m).unwrap();
    sample(m, 150);
    m.tally_test_compute_save(&checked).unwrap();
    drain_storage(m).unwrap();
    let saved = m.ledger.fixed_act(id).unwrap();
    assert_eq!(saved.tally.as_ref().unwrap().saved.len(), 1);
    assert_eq!(capture.entries().len(), 1);
    retire_bound_resource(m, id);
    let mut refused = false;
    for _ in 0..10 {
        sample(m, 150);
        if m.tally_approval(&checked, &saved.plan.groups, f.now)
            .is_err()
        {
            refused = true;
            break;
        }
        drain_storage(m).unwrap();
    }
    assert!(refused);
    let after = m.ledger.fixed_act(id).unwrap();
    assert_eq!(after.plan, saved.plan);
    assert_eq!(after.tally, saved.tally);
    assert!(after.result.is_none());
    assert_eq!(capture.entries().len(), 1);
    restart(m, &f.layouts[1], "local-retirement-partial");
    m.tally = Some(crate::table::member::tally::State::new(
        m.ledger.tally_policy().unwrap().unwrap(),
    ));
    m.set_transport_authority(Authority::adopted());
    sample(m, 150);
    assert!(m
        .tally_approval(&checked, &saved.plan.groups, f.now)
        .is_err());
    assert_eq!(m.ledger.fixed_act(id).unwrap().tally, saved.tally);
    assert_eq!(capture.entries().len(), 1);
    drop(f.members);
    for layout in f.layouts {
        std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
    }
}

#[test]
fn tally_local_retirement_keeps_complete_public_recovery_both_schemes() {
    for musig in [false, true] {
        let (mut f, checked, id) = ready(musig);
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let m = &mut f.members[1];
        let before = m.ledger.fixed_act(id).unwrap();
        let components = before.tally.as_ref().unwrap().components.len();
        for _ in 0..components {
            sample(m, 150);
            m.tally_test_begin_entry(
                &checked,
                crate::store::orderings::journal_worker::Reservation::new().unwrap(),
            );
            drain_storage(m).unwrap();
            sample(m, 150);
            m.tally_test_compute_save(&checked).unwrap();
            drain_storage(m).unwrap();
        }
        assert_eq!(capture.entries().len(), components);
        let saved = m.ledger.fixed_act(id).unwrap();
        assert!(saved.tally.as_ref().unwrap().complete());
        retire_bound_resource(m, id);
        m.clear_tally_chain();
        // Full public output is recovered before any local-resource/private gate.
        assert!(m
            .tally_approval(&checked, &saved.plan.groups, f.now)
            .unwrap()
            .is_none());
        drain_storage(m).unwrap();
        let recovered = m
            .tally_approval(&checked, &saved.plan.groups, f.now)
            .unwrap()
            .unwrap();
        assert_eq!(recovered.plan, saved.plan);
        assert_eq!(recovered.tally, saved.tally);
        assert!(recovered.result.is_some());
        assert_eq!(capture.entries().len(), components);
        assert_eq!(
            capture
                .entries()
                .iter()
                .copied()
                .collect::<BTreeSet<_>>()
                .len(),
            components
        );
        drop(f.members);
        for layout in f.layouts {
            std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
        }
    }
}

#[test]
fn tally_local_retirement_gate_requires_all_exact_local_claims_both_schemes() {
    use roundtable_core::store::signing_read::tally_private_resources_live as live;
    for musig in [false, true] {
        let (f, _, id) = ready(musig);
        let m = &f.members[1];
        let act = m.ledger.fixed_act(id).unwrap();
        let binding = &act.tally.as_ref().unwrap().bindings[0];
        let supply = m.ledger.tally_supply().unwrap();
        let allocations = m.ledger.nonce_windows().unwrap();
        assert!(live(&act, &supply, &allocations));
        let read = m.ledger.tally_private_read(id).unwrap();
        assert!(read.current(&m.ledger).unwrap().resources_live);
        for variant in 0..8 {
            let mut supply = supply.clone();
            let mut allocations = allocations.clone();
            match variant {
                0 => {
                    supply.windows.remove(&binding.header);
                }
                1 => supply.windows.get_mut(&binding.header).unwrap().retired = true,
                2 => supply.windows.get_mut(&binding.header).unwrap().activated = None,
                3 => supply.windows.get_mut(&binding.header).unwrap().allocation = [0; 16],
                4 => {
                    allocations.windows.remove(&binding.allocation);
                }
                5 => {
                    allocations
                        .windows
                        .get_mut(&binding.allocation)
                        .unwrap()
                        .retired = Some(crate::store::nonce_windows::Retirement::Local)
                }
                6 => allocations
                    .windows
                    .get_mut(&binding.allocation)
                    .unwrap()
                    .claims
                    .clear(),
                7 => {
                    for c in &mut allocations
                        .windows
                        .get_mut(&binding.allocation)
                        .unwrap()
                        .claims
                    {
                        c.transcript = [0; 32];
                    }
                }
                _ => unreachable!(),
            }
            assert!(
                !live(&act, &supply, &allocations),
                "private eligibility accepted missing/mismatched resource variant {variant}"
            );
        }
        drop(f.members);
        for layout in f.layouts {
            std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
        }
    }
}
