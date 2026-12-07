use super::*;
use crate::{
    store::orderings::{journal_worker, ApprovalPhase, ApprovalPreparation, PreparedApproval},
    table::fixed_signing::Error,
};
use std::task::Poll;

fn input(
    f: &ApprovalFixture<impl WalletView>,
) -> (crate::motion::signing_context::Checked, Vec<u32>) {
    let checked = f.members[1]
        .fixed_held_session(&f.wallet, &f.txid)
        .unwrap()
        .unwrap();
    let groups = checked
        .manifest()
        .groups
        .iter()
        .filter(|g| g.mask & 2 != 0)
        .map(|g| g.mask)
        .collect();
    (checked, groups)
}
fn job(
    f: &ApprovalFixture<impl WalletView>,
    checked: &crate::motion::signing_context::Checked,
    groups: &[u32],
    owner: &Arc<()>,
    lane: journal_worker::Reservation,
) -> ApprovalPreparation {
    let review = f.members[1].review_motion(&f.wallet, &f.txid).unwrap();
    f.members[1]
        .ledger
        .prepare_approval(
            checked,
            1,
            groups,
            crate::store::proposals::ExactAuthorization {
                txid: f.txid,
                outpoints: review.inputs,
                baseline_commitment: review.baseline_commitment,
                review_commitment: checked.review_commitment(),
                terms_id: review.terms_id,
                incarnation: review.incarnation,
                recovered: false,
                state: crate::store::latch::LatchState::Signing,
            },
            lane,
            crate::table::nonce_marker::installed(),
            Arc::downgrade(owner),
        )
        .unwrap()
}
fn drain(
    job: &mut ApprovalPreparation,
    ledger: &mut Ledger,
) -> Result<Option<PreparedApproval>, Error> {
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        match job.poll(ledger) {
            Poll::Ready(result) => return result,
            Poll::Pending => {
                assert!(Instant::now() < until);
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
}
fn no_private(ledger: &Ledger, id: [u8; 32]) {
    assert!(ledger
        .fixed_act_lookup(id)
        .unwrap()
        .is_none_or(|a| a.tally.is_none()));
    assert!(ledger
        .nonce_windows()
        .unwrap()
        .windows
        .values()
        .all(|w| w.claims.is_empty()));
}

/// Isolate the largest public dependency closure on real protected storage.
/// Timings describe one diagnosis, not the G3 distribution or native pacing.
#[test]
#[ignore = "diagnostic; maximum public dependency stages, not G3 qualification"]
fn tally_maximum_dependency_preparation_cost() {
    let (members, layouts, _, psbt) = setup_threshold(3);
    let (psbt, wallet) = largest_payment(&members, &psbt);
    let mut f = approval_fixture_from_setup_with_supply((members, layouts, wallet, psbt), None, 96);
    // All proposer production happened in fixture setup. The diagnostic only
    // saves this cosigner's consent/preparation and inspects public material.
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let (checked, groups) = input(&f);
    assert_eq!(checked.profile().inputs, 32);
    assert_eq!(checked.manifest().groups.len(), 6);
    assert_eq!(groups, [7, 11, 19]);
    let id = checked.plan(1, &groups).unwrap().id().unwrap();
    let owner = Arc::new(());
    let mut preparing = job(
        &f,
        &checked,
        &groups,
        &owner,
        journal_worker::Reservation::new().unwrap(),
    );
    let consent = drain(&mut preparing, &mut f.members[1].ledger)
        .unwrap()
        .unwrap();
    let mut preparing = consent
        .advance(&f.members[1].ledger, &checked, None, Arc::downgrade(&owner))
        .unwrap();
    let prepared = drain(&mut preparing, &mut f.members[1].ledger)
        .unwrap()
        .unwrap();
    assert_eq!(prepared.phase, ApprovalPhase::Prepared);
    let act = prepared.act(&f.members[1].ledger, &checked).unwrap();
    let journal = f.members[1].ledger.fixed_test_journal().journal_bytes();
    let history = f.history.lock().unwrap().events.clone();
    let start = Instant::now();
    let bundle = f.members[1]
        .tally_dependency_bundle(&checked, &act, f.now)
        .unwrap();
    eprintln!("Maximum dependency cost: phase=prepare inputs=32 groups=6 components=96 items={} work_us={}", bundle.items().len(), start.elapsed().as_micros());
    assert_eq!(bundle.act(), id);
    assert!(f.members[1]
        .ledger
        .tally_dependencies(id)
        .unwrap()
        .is_none());
    // Repeated samples authenticate the same public bytes. They never mint a
    // second set of wrappers, approve again or call a scalar signer.
    for sample in 0..12 {
        let start = Instant::now();
        let artifacts = bundle
            .verify(
                &checked,
                1,
                &f.members[1].stream,
                f.members[1].publisher.public(),
            )
            .unwrap();
        eprintln!(
            "Maximum dependency cost: phase=verify sample={sample} items={} work_us={}",
            artifacts.len(),
            start.elapsed().as_micros()
        );
        assert_eq!(artifacts.len(), bundle.items().len());
        no_private(&f.members[1].ledger, id);
        assert!(capture.entries().is_empty());
        assert_eq!(
            f.members[1].ledger.fixed_test_journal().journal_bytes(),
            journal
        );
        assert_eq!(f.history.lock().unwrap().events, history);
    }
    let m = &mut f.members[1];
    let started = Instant::now();
    let mut progressive = crate::table::tally_delivery::Preparation::new(
        &m.ledger,
        &checked,
        1,
        &m.stream,
        m.publisher.public(),
        f.now,
    )
    .unwrap();
    eprintln!(
        "Maximum dependency cost: phase=progressive-start work_us={}",
        started.elapsed().as_micros()
    );
    let mut finished = false;
    for turn in 0..4096 {
        let started = Instant::now();
        prepared.act(&m.ledger, &checked).unwrap();
        let step = progressive
            .step(
                &m.ledger,
                &checked,
                1,
                &m.stream,
                &m.publisher,
                &mut m.runtime,
            )
            .unwrap();
        eprintln!(
            "Maximum dependency cost: phase=progressive-turn turn={turn} work_us={}",
            started.elapsed().as_micros()
        );
        assert_eq!(m.ledger.fixed_test_journal().journal_bytes(), journal);
        assert_eq!(f.history.lock().unwrap().events, history);
        no_private(&m.ledger, id);
        assert!(capture.entries().is_empty());
        if let Poll::Ready(result) = step {
            assert_eq!(result.act(), id);
            assert_eq!(result.items().len(), bundle.items().len());
            assert_eq!(
                result
                    .items()
                    .iter()
                    .map(|i| (&i.logical, &i.seal, i.at))
                    .collect::<Vec<_>>(),
                bundle
                    .items()
                    .iter()
                    .map(|i| (&i.logical, &i.seal, i.at))
                    .collect::<Vec<_>>()
            );
            result
                .verify(&checked, 1, &m.stream, m.publisher.public())
                .unwrap();
            assert!(turn >= bundle.items().len() * 3);
            finished = true;
            break;
        }
    }
    assert!(finished);
}

/// Cost diagnosis only: public preparation on real storage with scripted relay
/// history. No timing threshold, application pacing or private continuation is
/// qualified here. Separate measurements overlap and must not be added.
#[test]
#[ignore = "diagnostic; twelve public-cost samples, not G3 qualification"]
fn tally_approval_ready_six_component_public_cost() {
    let (members, layouts, wallet, psbt) = setup_threshold(3);
    let (wallet, psbt) = crash_wallet(members[0].frost_policy().unwrap(), wallet, psbt);
    assert_eq!(psbt.inputs.len(), 2);
    let mut f = approval_fixture_from_setup((members, layouts, wallet, psbt), None);
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let (checked, groups) = input(&f);
    assert_eq!(
        checked
            .manifest()
            .groups
            .iter()
            .map(|g| g.mask)
            .collect::<Vec<_>>(),
        [7, 11, 13, 19, 21, 25]
    );
    assert_eq!(groups, [7, 11, 19]);
    let id = checked.plan(1, &groups).unwrap().id().unwrap();
    let owner = Arc::new(());
    let lane = journal_worker::Reservation::new().unwrap();
    let mut preparing = job(&f, &checked, &groups, &owner, lane);
    let consent = drain(&mut preparing, &mut f.members[1].ledger)
        .unwrap()
        .unwrap();
    let mut preparing = consent
        .advance(&f.members[1].ledger, &checked, None, Arc::downgrade(&owner))
        .unwrap();
    let prepared = drain(&mut preparing, &mut f.members[1].ledger)
        .unwrap()
        .unwrap();
    let act = prepared.act(&f.members[1].ledger, &checked).unwrap();
    let bundle = f.members[1]
        .tally_dependency_bundle(&checked, &act, f.now)
        .unwrap();
    let mut preparing = prepared
        .advance(
            &f.members[1].ledger,
            &checked,
            Some(bundle),
            Arc::downgrade(&owner),
        )
        .unwrap();
    let ready = drain(&mut preparing, &mut f.members[1].ledger)
        .unwrap()
        .unwrap();
    assert_eq!(ready.phase, ApprovalPhase::Delivery);
    let original = ready.act(&f.members[1].ledger, &checked).unwrap();
    assert!(original.dependencies.is_some());
    assert!(f.members[1].ledger.tally_dependency_ready(id).unwrap());
    let journal = f.members[1].ledger.fixed_test_journal().journal_bytes();
    let history = f.history.lock().unwrap().events.clone();
    for sample in 0..12 {
        macro_rules! measure {
            ($phase:literal, $body:expr) => {{
                let started = Instant::now();
                let value = $body;
                eprintln!(
                    "Approval public cost: sample={sample} phase={} work_us={}",
                    $phase,
                    started.elapsed().as_micros()
                );
                value
            }};
        }
        let held = measure!("held", f.members[1].fixed_held_session(&f.wallet, &f.txid))
            .unwrap()
            .unwrap();
        assert_eq!(held.id(), checked.id());
        measure!("review", f.members[1].review_motion(&f.wallet, &f.txid)).unwrap();
        measure!("validate", ready.validate(&f.members[1].ledger, &held)).unwrap();
        let act = measure!("act", ready.act(&f.members[1].ledger, &held)).unwrap();
        assert_eq!(act, original);
        let bundle = measure!(
            "dependency-load",
            f.members[1].ledger.tally_dependencies(id)
        )
        .unwrap()
        .unwrap();
        assert!(!measure!(
            "dependency-verify",
            bundle.verify(
                &held,
                1,
                &f.members[1].stream,
                f.members[1].publisher.public()
            )
        )
        .unwrap()
        .is_empty());
        measure!(
            "dependency-bundle",
            f.members[1].tally_dependency_bundle(&held, &act, f.now)
        )
        .unwrap();
        assert!(measure!(
            "dependency-ready",
            f.members[1].ledger.tally_dependency_ready(id)
        )
        .unwrap());
        no_private(&f.members[1].ledger, id);
        assert!(capture.entries().is_empty());
        assert_eq!(
            f.members[1].ledger.fixed_test_journal().journal_bytes(),
            journal
        );
        assert_eq!(f.history.lock().unwrap().events, history);
    }
}

#[test]
fn tally_approval_preparation_retained_input_cannot_hide_missing_or_corrupt_manifest() {
    for musig in [false, true] {
        for prepared_act in [false, true] {
            for corrupt in [false, true] {
                let mut f = approval_fixture_mode(musig, None);
                let capture =
                    crate::motion::signing_context::private_entry_observer::Capture::start();
                let (checked, groups) = input(&f);
                let id = checked.plan(1, &groups).unwrap().id().unwrap();
                let owner = Arc::new(());
                let mut preparing = job(
                    &f,
                    &checked,
                    &groups,
                    &owner,
                    journal_worker::Reservation::new().unwrap(),
                );
                let ready = drain(&mut preparing, &mut f.members[1].ledger)
                    .unwrap()
                    .unwrap();
                assert_eq!(ready.phase, ApprovalPhase::Consent);
                let ready = if prepared_act {
                    let mut preparing = ready
                        .advance(&f.members[1].ledger, &checked, None, Arc::downgrade(&owner))
                        .unwrap();
                    let ready = drain(&mut preparing, &mut f.members[1].ledger)
                        .unwrap()
                        .unwrap();
                    assert_eq!(ready.phase, ApprovalPhase::Prepared);
                    ready
                } else {
                    ready
                };
                ready.validate(&f.members[1].ledger, &checked).unwrap();
                let index = f.members[1].ledger.fixed_test_journal();
                let journal = index.journal_bytes();
                let reference = if prepared_act {
                    // The act's separate installed manifest must also remain
                    // readable; it is not the admission source used by validate.
                    ready.act(&f.members[1].ledger, &checked).unwrap().manifest
                } else {
                    // Consent alone still resolves the authenticated admission
                    // bundle; there is not yet a local act's manifest file.
                    let ticket = index
                        .admission
                        .fixed_by_proposer
                        .get(&(f.txid.to_byte_array(), 0))
                        .unwrap();
                    index
                        .admission
                        .entries
                        .get(ticket)
                        .unwrap()
                        .prepared
                        .bundle
                        .clone()
                };
                let path = f.layouts[1]
                    .signing
                    .join("objects")
                    .join(crate::socket::event::lower_hex(&reference.digest));
                if corrupt {
                    let mut bytes = std::fs::read(&path).unwrap();
                    bytes[reference.length as usize - 1] ^= 1;
                    std::fs::write(&path, bytes).unwrap();
                } else {
                    std::fs::remove_file(&path).unwrap();
                }
                if prepared_act {
                    ready.validate(&f.members[1].ledger, &checked).unwrap();
                    assert!(ready.act(&f.members[1].ledger, &checked).is_err());
                } else {
                    assert!(ready.validate(&f.members[1].ledger, &checked).is_err());
                    assert!(ready
                        .advance(&f.members[1].ledger, &checked, None, Arc::downgrade(&owner))
                        .is_err());
                }
                no_private(&f.members[1].ledger, id);
                assert!(capture.entries().is_empty());
                assert_eq!(
                    f.members[1].ledger.fixed_test_journal().journal_bytes(),
                    journal
                );
            }
        }
    }
}

fn member_delivery(
    f: &mut ApprovalFixture<impl WalletView>,
) -> (
    crate::motion::signing_context::Checked,
    Vec<u32>,
    ReviewedPayment,
    crate::store::fixed_acts::Act,
) {
    let (checked, groups) = input(f);
    let review = f.members[1].review_motion(&f.wallet, &f.txid).unwrap();
    // Drive cooperative public units without advancing the original clock.
    for _ in 0..4096 {
        let result = f.members[1]
            .tally_prepare_approval(&review, &checked, &groups, f.now)
            .unwrap();
        drain_storage(&mut f.members[1]).unwrap();
        if let Some(act) = result {
            assert_eq!(
                f.members[1].tally_test_approval_ready().unwrap().0,
                ApprovalPhase::Delivery
            );
            return (checked, groups, review, act);
        }
    }
    panic!("original approval must reach its delivery handoff");
}

#[test]
fn tally_dependency_progression_matches_original_and_reauthenticates_stored_bundle() {
    use crate::table::tally_delivery::Preparation;
    for musig in [false, true] {
        let mut f = approval_fixture_mode(musig, None);
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let (checked, groups) = input(&f);
        let owner = Arc::new(());
        let mut preparing = job(
            &f,
            &checked,
            &groups,
            &owner,
            journal_worker::Reservation::new().unwrap(),
        );
        let consent = drain(&mut preparing, &mut f.members[1].ledger)
            .unwrap()
            .unwrap();
        let mut preparing = consent
            .advance(&f.members[1].ledger, &checked, None, Arc::downgrade(&owner))
            .unwrap();
        let prepared = drain(&mut preparing, &mut f.members[1].ledger)
            .unwrap()
            .unwrap();
        let worker = prepared.test_worker_id();
        let act = prepared.act(&f.members[1].ledger, &checked).unwrap();
        let reference = f.members[1]
            .tally_dependency_bundle(&checked, &act, f.now)
            .unwrap();
        let journal = f.members[1].ledger.fixed_test_journal().journal_bytes();
        let history = f.history.lock().unwrap().events.clone();
        let m = &mut f.members[1];
        let mut work = Preparation::new(
            &m.ledger,
            &checked,
            1,
            &m.stream,
            m.publisher.public(),
            f.now,
        )
        .unwrap();
        let mut turns = 0;
        let result = loop {
            turns += 1;
            assert!(turns < 1024);
            prepared.act(&m.ledger, &checked).unwrap();
            assert_eq!(prepared.test_worker_id(), worker);
            let step = work
                .step(
                    &m.ledger,
                    &checked,
                    1,
                    &m.stream,
                    &m.publisher,
                    &mut m.runtime,
                )
                .unwrap();
            assert_eq!(m.ledger.fixed_test_journal().journal_bytes(), journal);
            assert!(m
                .ledger
                .tally_dependencies(act.plan.id().unwrap())
                .unwrap()
                .is_none());
            assert_eq!(f.history.lock().unwrap().events, history);
            no_private(&m.ledger, act.plan.id().unwrap());
            assert!(capture.entries().is_empty());
            if let Poll::Ready(bundle) = step {
                break bundle;
            }
        };
        assert!(turns > reference.items().len() * 3);
        let originals = |bundle: &crate::table::tally_delivery::Bundle| {
            bundle
                .items()
                .iter()
                .map(|i| (i.logical, i.seal.clone(), i.at, i.class))
                .collect::<Vec<_>>()
        };
        assert_eq!(originals(&result), originals(&reference));
        result
            .verify(&checked, 1, &m.stream, m.publisher.public())
            .unwrap();
        assert!(work
            .step(
                &m.ledger,
                &checked,
                1,
                &m.stream,
                &m.publisher,
                &mut m.runtime
            )
            .is_err());
        let exact = result.encode().unwrap();
        let mut installing = prepared
            .advance(&m.ledger, &checked, Some(result), Arc::downgrade(&owner))
            .unwrap();
        drain(&mut installing, &mut m.ledger).unwrap().unwrap();
        // Reopening a stored closure verifies the same complete bytes, without
        // generating new wrappers or treating its reference as a proof. Its
        // complete originals do not depend on an older unused evidence file.
        let old_evidence = f.layouts[1]
            .signing
            .join("objects")
            .join(crate::socket::event::lower_hex(&act.evidence.digest));
        std::fs::remove_file(old_evidence).unwrap();
        let mut stored = Preparation::new(
            &m.ledger,
            &checked,
            1,
            &m.stream,
            m.publisher.public(),
            f.now + 1,
        )
        .unwrap();
        let mut result = None;
        for _ in 0..1024 {
            if let Poll::Ready(bundle) = stored
                .step(
                    &m.ledger,
                    &checked,
                    1,
                    &m.stream,
                    &m.publisher,
                    &mut m.runtime,
                )
                .unwrap()
            {
                result = Some(bundle);
                break;
            }
        }
        assert_eq!(result.unwrap().encode().unwrap(), exact);
        let mut damaged = Preparation::new(
            &m.ledger,
            &checked,
            1,
            &m.stream,
            m.publisher.public(),
            f.now,
        )
        .unwrap();
        assert!(damaged
            .step(
                &m.ledger,
                &checked,
                1,
                &m.stream,
                &m.publisher,
                &mut m.runtime
            )
            .unwrap()
            .is_pending());
        let reference = m
            .ledger
            .fixed_act(act.plan.id().unwrap())
            .unwrap()
            .dependencies
            .unwrap();
        let path = f.layouts[1]
            .signing
            .join("objects")
            .join(crate::socket::event::lower_hex(&reference.digest));
        let bytes = std::fs::read(&path).unwrap();
        let mut corrupt = bytes.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        std::fs::write(&path, corrupt).unwrap();
        assert!(damaged
            .step(
                &m.ledger,
                &checked,
                1,
                &m.stream,
                &m.publisher,
                &mut m.runtime
            )
            .is_err());
        std::fs::write(path, bytes).unwrap();
        assert!(damaged
            .step(
                &m.ledger,
                &checked,
                1,
                &m.stream,
                &m.publisher,
                &mut m.runtime
            )
            .is_err());
        assert!(capture.entries().is_empty());
        assert_eq!(f.history.lock().unwrap().events, history);
    }
}

#[test]
fn tally_dependency_pending_work_refuses_changed_context_or_missing_evidence() {
    use crate::crypto::stream::{Plane, PublisherKey, StreamKey};
    for musig in [false, true] {
        for change in 0..4 {
            let mut f = approval_fixture_mode(musig, None);
            let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
            let (checked, groups) = input(&f);
            let review = f.members[1].review_motion(&f.wallet, &f.txid).unwrap();
            let id = checked.plan(1, &groups).unwrap().id().unwrap();
            for _ in 0..2 {
                assert!(f.members[1]
                    .tally_prepare_approval(&review, &checked, &groups, f.now)
                    .unwrap()
                    .is_none());
                drain_storage(&mut f.members[1]).unwrap();
            }
            let original_worker = f.members[1].tally_test_approval_ready().unwrap();
            assert_eq!(original_worker.0, ApprovalPhase::Prepared);
            // At least one real public unit has run, but no dependency write is
            // owed. The same Prepared owner and worker must survive the yield.
            assert!(f.members[1]
                .tally_prepare_approval(&review, &checked, &groups, f.now)
                .unwrap()
                .is_none());
            assert_eq!(
                f.members[1].tally_test_approval_ready(),
                Some(original_worker)
            );
            let journal = f.members[1].ledger.fixed_test_journal().journal_bytes();
            match change {
                0 => {
                    f.members[1].stream =
                        StreamKey::derive(Plane::Table, &[231; 32], &[232; 32]).unwrap()
                }
                1 => {
                    f.members[1].publisher = PublisherKey::from_secret(
                        bitcoin::secp256k1::SecretKey::from_slice(&[233; 32]).unwrap(),
                    )
                }
                _ => {
                    let act = f.members[1].ledger.fixed_act(id).unwrap();
                    let reference = if change == 2 {
                        act.evidence
                    } else {
                        act.manifest
                    };
                    let path = f.layouts[1]
                        .signing
                        .join("objects")
                        .join(crate::socket::event::lower_hex(&reference.digest));
                    std::fs::remove_file(path).unwrap();
                }
            }
            assert!(f.members[1]
                .tally_prepare_approval(&review, &checked, &groups, f.now)
                .is_err());
            assert!(f.members[1].tally_test_approval_ready().is_none());
            assert!(f.members[1]
                .ledger
                .fixed_act(id)
                .unwrap()
                .dependencies
                .is_none());
            no_private(&f.members[1].ledger, id);
            assert!(capture.entries().is_empty());
            assert_eq!(
                f.members[1].ledger.fixed_test_journal().journal_bytes(),
                journal
            );
        }
    }
}

#[test]
fn tally_approval_preparation_delivery_rechecks_current_objects() {
    for musig in [false, true] {
        for object in 0..3 {
            for corrupt in [false, true] {
                let mut f = approval_fixture_mode(musig, None);
                let capture =
                    crate::motion::signing_context::private_entry_observer::Capture::start();
                let (checked, groups, review, act) = member_delivery(&mut f);
                let id = act.plan.id().unwrap();
                let journal = f.members[1].ledger.fixed_test_journal().journal_bytes();
                let windows = f.members[1].ledger.nonce_windows().unwrap();
                let history = f.history.lock().unwrap().events.clone();
                let again = f.members[1]
                    .tally_prepare_approval(&review, &checked, &groups, f.now)
                    .unwrap()
                    .unwrap();
                assert_eq!(again, act);
                let reference = match object {
                    0 => act.manifest.clone(),
                    1 => act.dependencies.clone().unwrap(),
                    _ => {
                        let index = f.members[1].ledger.fixed_test_journal();
                        let ticket = index
                            .admission
                            .fixed_by_proposer
                            .get(&(f.txid.to_byte_array(), 0))
                            .unwrap();
                        index
                            .admission
                            .entries
                            .get(ticket)
                            .unwrap()
                            .prepared
                            .bundle
                            .clone()
                    }
                };
                let path = f.layouts[1]
                    .signing
                    .join("objects")
                    .join(crate::socket::event::lower_hex(&reference.digest));
                if corrupt {
                    let mut bytes = std::fs::read(&path).unwrap();
                    bytes[reference.length as usize - 1] ^= 1;
                    std::fs::write(&path, bytes).unwrap();
                } else {
                    std::fs::remove_file(&path).unwrap();
                }
                assert!(f.members[1].tally_prepare_approval(&review, &checked, &groups, f.now).is_err(),
                    "delivery must authenticate current object {object}; musig={musig} corrupt={corrupt}");
                no_private(&f.members[1].ledger, id);
                assert!(capture.entries().is_empty());
                assert_eq!(f.members[1].ledger.nonce_windows().unwrap(), windows);
                assert_eq!(
                    f.members[1].ledger.fixed_test_journal().journal_bytes(),
                    journal
                );
                assert_eq!(f.history.lock().unwrap().events, history);
            }
        }
    }
}

#[test]
fn tally_approval_preparation_delivery_rechecks_current_reservation() {
    for musig in [false, true] {
        let mut f = approval_fixture_mode(musig, None);
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let (checked, groups, review, act) = member_delivery(&mut f);
        let id = act.plan.id().unwrap();
        let auth = f.members[1].ledger.exact_authorization(&f.txid).unwrap();
        assert!(f.members[1].ledger.tally_dependency_ready(id).unwrap());
        assert_eq!(
            f.members[1]
                .tally_prepare_approval(&review, &checked, &groups, f.now)
                .unwrap()
                .unwrap(),
            act
        );
        // A valid settlement frame removes capacity without changing the
        // protected dependency, act, consent or live original approval owner.
        f.members[1]
            .ledger
            .tally_test_settle_dependency_capacity(id)
            .unwrap();
        f.members[1].ledger.ensure_usable().unwrap();
        assert_eq!(f.members[1].ledger.fixed_act(id).unwrap(), act);
        assert_eq!(
            f.members[1].ledger.exact_authorization(&f.txid).unwrap(),
            auth
        );
        assert!(!f.members[1].ledger.tally_dependency_ready(id).unwrap());
        let journal = f.members[1].ledger.fixed_test_journal().journal_bytes();
        let windows = f.members[1].ledger.nonce_windows().unwrap();
        let history = f.history.lock().unwrap().events.clone();
        assert!(matches!(
            f.members[1].tally_prepare_approval(&review, &checked, &groups, f.now),
            Err(SpendError::Signing)
        ));
        no_private(&f.members[1].ledger, id);
        assert!(capture.entries().is_empty());
        assert_eq!(
            f.members[1].ledger.fixed_test_journal().journal_bytes(),
            journal
        );
        assert_eq!(f.members[1].ledger.nonce_windows().unwrap(), windows);
        assert_eq!(f.history.lock().unwrap().events, history);
    }
}

#[test]
fn tally_approval_preparation_public_proof_refuses_changed_table_or_publisher() {
    use crate::crypto::stream::{Plane, PublisherKey, StreamKey};
    for musig in [false, true] {
        for context in 0..3 {
            let mut f = approval_fixture_mode(musig, None);
            let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
            let (checked, groups, review, act) = member_delivery(&mut f);
            let id = act.plan.id().unwrap();
            let journal = f.members[1].ledger.fixed_test_journal().journal_bytes();
            let windows = f.members[1].ledger.nonce_windows().unwrap();
            let history = f.history.lock().unwrap().events.clone();
            match context {
                0 | 1 => {
                    let plane = if context == 0 {
                        Plane::Table
                    } else {
                        Plane::Formation
                    };
                    let other = StreamKey::derive(plane, &[231; 32], &[232; 32]).unwrap();
                    assert_ne!(other.commitment(), f.members[1].stream.commitment());
                    f.members[1].stream = other;
                }
                _ => {
                    let other = PublisherKey::from_secret(
                        bitcoin::secp256k1::SecretKey::from_slice(&[233; 32]).unwrap(),
                    );
                    assert_ne!(other.public(), f.members[1].publisher.public());
                    f.members[1].publisher = other;
                }
            }
            assert!(
                f.members[1]
                    .tally_prepare_approval(&review, &checked, &groups, f.now)
                    .is_err(),
                "retained public proof must reject changed context {context}; musig={musig}"
            );
            no_private(&f.members[1].ledger, id);
            assert!(capture.entries().is_empty());
            assert_eq!(f.members[1].ledger.nonce_windows().unwrap(), windows);
            assert_eq!(
                f.members[1].ledger.fixed_test_journal().journal_bytes(),
                journal
            );
            assert_eq!(f.history.lock().unwrap().events, history);
        }
    }
}

#[test]
#[ignore = "diagnostic; twelve original delivery turns, not G3 qualification"]
fn tally_approval_delivery_six_component_turn_cost() {
    let (members, layouts, wallet, psbt) = setup_threshold(3);
    let (wallet, psbt) = crash_wallet(members[0].frost_policy().unwrap(), wallet, psbt);
    let mut f = approval_fixture_from_setup((members, layouts, wallet, psbt), None);
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let (checked, groups, review, act) = member_delivery(&mut f);
    assert_eq!(
        checked
            .manifest()
            .groups
            .iter()
            .map(|g| g.mask)
            .collect::<Vec<_>>(),
        [7, 11, 13, 19, 21, 25]
    );
    assert_eq!(review.inputs.len(), 2);
    assert_eq!(groups, [7, 11, 19]);
    let journal = f.members[1].ledger.fixed_test_journal().journal_bytes();
    let history = f.history.lock().unwrap().events.clone();
    for sample in 0..12 {
        let started = Instant::now();
        let again = f.members[1]
            .tally_prepare_approval(&review, &checked, &groups, f.now)
            .unwrap()
            .unwrap();
        eprintln!(
            "Approval delivery turn cost: sample={sample} work_us={}",
            started.elapsed().as_micros()
        );
        assert_eq!(again, act);
        no_private(&f.members[1].ledger, act.plan.id().unwrap());
        assert!(capture.entries().is_empty());
        assert_eq!(
            f.members[1].ledger.fixed_test_journal().journal_bytes(),
            journal
        );
        assert_eq!(f.history.lock().unwrap().events, history);
    }
}

#[test]
fn tally_approval_preparation_keeps_worker_through_public_objects_and_delivery_budget() {
    let mut f = approval_fixture();
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let (checked, groups) = input(&f);
    let id = checked.plan(1, &groups).unwrap().id().unwrap();
    let owner = Arc::new(());
    let lane = journal_worker::Reservation::new().unwrap();
    let worker = lane.worker_id();
    let mut preparing = job(&f, &checked, &groups, &owner, lane);
    assert!(f.members[1]
        .ledger
        .exact_authorization(&f.txid)
        .unwrap()
        .is_none());
    let consent = drain(&mut preparing, &mut f.members[1].ledger)
        .unwrap()
        .unwrap();
    assert_eq!(consent.phase, ApprovalPhase::Consent);
    assert_eq!(consent.test_worker_id(), Some(worker));
    assert!(f.members[1]
        .ledger
        .exact_authorization(&f.txid)
        .unwrap()
        .is_some_and(|a| !a.recovered));
    assert!(f.members[1].ledger.fixed_act_lookup(id).unwrap().is_none());
    let mut preparing = consent
        .advance(&f.members[1].ledger, &checked, None, Arc::downgrade(&owner))
        .unwrap();
    assert_eq!(preparing.test_worker_id(), Some(worker));
    let prepared = drain(&mut preparing, &mut f.members[1].ledger)
        .unwrap()
        .unwrap();
    let act = prepared.act(&f.members[1].ledger, &checked).unwrap();
    assert_eq!(prepared.phase, ApprovalPhase::Prepared);
    assert_eq!(prepared.test_worker_id(), Some(worker));
    assert!(act.dependencies.is_none());
    // Resolving the act reads both exact installed public objects; a journal
    // reference without its file cannot satisfy this handoff.
    no_private(&f.members[1].ledger, id);
    let bundle = f.members[1]
        .tally_dependency_bundle(&checked, &act, f.now)
        .unwrap();
    let mut preparing = prepared
        .advance(
            &f.members[1].ledger,
            &checked,
            Some(bundle),
            Arc::downgrade(&owner),
        )
        .unwrap();
    assert_eq!(preparing.test_worker_id(), Some(worker));
    let ready = drain(&mut preparing, &mut f.members[1].ledger)
        .unwrap()
        .unwrap();
    assert_eq!(ready.phase, ApprovalPhase::Delivery);
    assert!(ready.test_worker_id().is_none());
    assert!(f.members[1].ledger.tally_dependency_ready(id).unwrap());
    assert!(ready
        .act(&f.members[1].ledger, &checked)
        .unwrap()
        .dependencies
        .is_some());
    no_private(&f.members[1].ledger, id);
    assert!(capture.entries().is_empty());
}
#[test]
fn tally_approval_preparation_close_during_write_keeps_lease_and_stops_next_effect() {
    let mut f = approval_fixture();
    let (checked, groups) = input(&f);
    let id = checked.plan(1, &groups).unwrap().id().unwrap();
    let owner = Arc::new(());
    let (lane, observed, release) = journal_worker::Reservation::gated_once();
    let mut preparing = job(&f, &checked, &groups, &owner, lane);
    let until = Instant::now() + Duration::from_secs(2);
    loop {
        assert!(matches!(
            preparing.poll(&mut f.members[1].ledger),
            Poll::Pending
        ));
        if observed.try_recv().is_ok() {
            break;
        }
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(1));
    }
    drop(owner);
    assert!(!preparing.ready());
    assert!(Ledger::open(&f.layouts[1], &mut OsEntropy).is_err());
    release.send(()).unwrap();
    assert!(drain(&mut preparing, &mut f.members[1].ledger)
        .unwrap()
        .is_none());
    no_private(&f.members[1].ledger, id);
    assert!(f.members[1]
        .ledger
        .exact_authorization(&f.txid)
        .unwrap()
        .is_none());
}
#[test]
fn tally_approval_preparation_stale_sql_and_foreign_owner_refuse_before_consent() {
    let mut f = approval_fixture();
    let (checked, groups) = input(&f);
    let id = checked.plan(1, &groups).unwrap().id().unwrap();
    let owner = Arc::new(());
    let mut preparing = job(
        &f,
        &checked,
        &groups,
        &owner,
        journal_worker::Reservation::new().unwrap(),
    );
    assert!(matches!(
        preparing.poll(&mut f.members[0].ledger),
        Poll::Ready(Err(Error::Binding))
    ));
    f.members[1].ledger.connection().execute_batch("CREATE TABLE approval_revision_test(v INTEGER); INSERT INTO approval_revision_test VALUES(1)").unwrap();
    assert!(matches!(
        preparing.poll(&mut f.members[1].ledger),
        Poll::Ready(Err(Error::Store(LedgerError::StaleProposal)))
    ));
    assert!(f.members[1]
        .ledger
        .exact_authorization(&f.txid)
        .unwrap()
        .is_none());
    no_private(&f.members[1].ledger, id);
}
#[test]
fn tally_approval_preparation_member_close_before_first_effect_saves_no_consent() {
    let mut f = approval_fixture();
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let (checked, groups) = input(&f);
    let id = checked.plan(1, &groups).unwrap().id().unwrap();
    let review = f.members[1].review_motion(&f.wallet, &f.txid).unwrap();
    f.members[1]
        .commit_approval(&f.wallet, &Chain, &review, f.now)
        .unwrap();
    assert!(f.members[1].storage_pending());
    assert!(f.members[1]
        .ledger
        .exact_authorization(&f.txid)
        .unwrap()
        .is_none());
    let mut retired = f.members.remove(1).retire_tally_completion().unwrap();
    assert_eq!(
        drain_retirement(&mut retired),
        crate::table::member::TallyRetirementStatus::Released
    );
    let ledger = Ledger::open(&f.layouts[1], &mut OsEntropy).unwrap();
    assert!(ledger.exact_authorization(&f.txid).unwrap().is_none());
    no_private(&ledger, id);
    assert!(capture.entries().is_empty());
}
#[test]
fn tally_approval_preparation_sql_drift_during_write_requires_reopen_before_adoption() {
    let mut f = approval_fixture();
    let (checked, groups) = input(&f);
    let id = checked.plan(1, &groups).unwrap().id().unwrap();
    let owner = Arc::new(());
    let (lane, observed, release) = journal_worker::Reservation::gated_once();
    let mut preparing = job(&f, &checked, &groups, &owner, lane);
    let until = Instant::now() + Duration::from_secs(2);
    loop {
        assert!(matches!(
            preparing.poll(&mut f.members[1].ledger),
            Poll::Pending
        ));
        if observed.try_recv().is_ok() {
            break;
        }
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(1));
    }
    f.members[1]
        .ledger
        .connection()
        .execute_batch("CREATE TABLE approval_pending_drift(v INTEGER); INSERT INTO approval_pending_drift VALUES(1)")
        .unwrap();
    release.send(()).unwrap();
    assert!(matches!(
        drain(&mut preparing, &mut f.members[1].ledger),
        Err(Error::Store(LedgerError::ReopenRequired))
    ));
    assert!(f.members[1].ledger.exact_authorization(&f.txid).is_err());
    drop(preparing);
    drop(f.members.remove(1));
    let ledger = Ledger::open(&f.layouts[1], &mut OsEntropy).unwrap();
    assert!(ledger.exact_authorization(&f.txid).unwrap().is_none());
    no_private(&ledger, id);
}
#[test]
fn tally_approval_preparation_completed_fact_cannot_change_original_live_owner() {
    let mut f = approval_fixture();
    let (checked, groups) = input(&f);
    let owner = Arc::new(());
    let mut preparing = job(
        &f,
        &checked,
        &groups,
        &owner,
        journal_worker::Reservation::new().unwrap(),
    );
    let ready = drain(&mut preparing, &mut f.members[1].ledger)
        .unwrap()
        .unwrap();
    assert!(ready.validate(&f.members[0].ledger, &checked).is_err());
    let replacement = Arc::new(());
    assert!(matches!(
        ready.advance(
            &f.members[1].ledger,
            &checked,
            None,
            Arc::downgrade(&replacement)
        ),
        Err(Error::Binding)
    ));
    let mut preparing = job(
        &f,
        &checked,
        &groups,
        &owner,
        journal_worker::Reservation::new().unwrap(),
    );
    let ready = drain(&mut preparing, &mut f.members[1].ledger)
        .unwrap()
        .unwrap();
    drop(owner);
    assert!(ready.validate(&f.members[1].ledger, &checked).is_err());
    assert!(matches!(
        ready.advance(
            &f.members[1].ledger,
            &checked,
            None,
            Arc::downgrade(&replacement)
        ),
        Err(Error::Store(LedgerError::ContextMismatch))
    ));
}
struct CommandAdmission(Arc<std::sync::atomic::AtomicBool>);
impl crate::store::TallyStorageAdmission for CommandAdmission {
    fn invoke(&self, work: &mut dyn FnMut()) -> Result<(), LedgerError> {
        if !self.0.load(Ordering::Acquire) {
            return Err(LedgerError::StaleProposal);
        }
        work();
        Ok(())
    }
}
#[test]
fn tally_approval_preparation_original_command_cancel_expiry_and_revocation_stop_consent() {
    let mut f = approval_fixture();
    let review = f.members[1].review_motion(&f.wallet, &f.txid).unwrap();
    let (checked, groups) = input(&f);
    let id = checked.plan(1, &groups).unwrap().id().unwrap();
    for case in 0..3 {
        f.members[1]
            .commit_approval(&f.wallet, &Chain, &review, f.now)
            .unwrap();
        let current = Arc::new(std::sync::atomic::AtomicBool::new(case != 2));
        let deadline = if case == 1 {
            crate::elapsed::Deadline::expired()
        } else {
            crate::elapsed::Deadline::after(Duration::from_secs(5)).unwrap()
        };
        let guard = f.members[1]
            .retain_pending_tally_approval(&review, deadline, Arc::new(CommandAdmission(current)))
            .unwrap()
            .unwrap();
        let receipt = guard.receipt();
        assert!(!receipt.saved());
        if case == 0 {
            drop(guard);
        } else {
            let result = drain_storage(&mut f.members[1]);
            if case == 1 {
                result.unwrap();
            } else {
                assert!(matches!(
                    result,
                    Err(SpendError::Store(LedgerError::StaleProposal))
                ));
            }
            drop(guard);
        }
        drain_storage(&mut f.members[1]).unwrap();
        assert!(!receipt.saved());
        assert!(!f.members[1].approval_saved_for_review(&review).unwrap());
        no_private(&f.members[1].ledger, id);
    }
}
#[test]
fn tally_approval_preparation_saved_consent_outlives_command_but_not_member_owner() {
    let mut f = approval_fixture();
    let review = f.members[1].review_motion(&f.wallet, &f.txid).unwrap();
    let (checked, groups) = input(&f);
    let id = checked.plan(1, &groups).unwrap().id().unwrap();
    f.members[1]
        .commit_approval(&f.wallet, &Chain, &review, f.now)
        .unwrap();
    let guard = f.members[1]
        .retain_pending_tally_approval(
            &review,
            crate::elapsed::Deadline::after(Duration::from_secs(5)).unwrap(),
            Arc::new(CommandAdmission(Arc::new(
                std::sync::atomic::AtomicBool::new(true),
            ))),
        )
        .unwrap()
        .unwrap();
    let receipt = guard.receipt();
    assert!(!receipt.saved());
    assert!(matches!(
        f.members[1].approval_saved_for_review(&review),
        Err(SpendError::Store(LedgerError::Pending))
    ));
    drain_storage(&mut f.members[1]).unwrap();
    assert!(f.members[1].approval_saved_for_review(&review).unwrap());
    assert!(receipt.saved());
    drop(guard);
    let mut finished = false;
    for _ in 0..4096 {
        let result = f.members[1]
            .tally_prepare_approval(&review, &checked, &groups, f.now)
            .unwrap();
        match f.members[1].approval_saved_for_review(&review) {
            Ok(saved) => assert!(saved, "public work cannot hide durable consent"),
            Err(SpendError::Store(LedgerError::Pending)) => {}
            other => panic!("unexpected approval observation: {other:?}"),
        }
        assert!(
            receipt.saved(),
            "later public work cannot hide the original receipt"
        );
        drain_storage(&mut f.members[1]).unwrap();
        if result.is_some() {
            finished = true;
            break;
        }
    }
    assert!(finished);
    assert!(f.members[1].ledger.tally_dependency_ready(id).unwrap());
    no_private(&f.members[1].ledger, id);
}
#[test]
fn tally_approval_preparation_worker_exhaustion_is_pending_not_false_success() {
    let mut f = approval_fixture();
    let review = f.members[1].review_motion(&f.wallet, &f.txid).unwrap();
    let mut held = Vec::new();
    while let Ok(lane) = journal_worker::Reservation::new() {
        held.push(lane);
    }
    assert!(!held.is_empty());
    assert!(matches!(
        f.members[1].commit_approval(&f.wallet, &Chain, &review, f.now),
        Err(SpendError::Store(LedgerError::Pending))
    ));
    assert!(!f.members[1].storage_pending());
    assert!(!f.members[1].approval_saved_for_review(&review).unwrap());
    drop(held);
}

/// Public work on the maximum payment shape. Setup signs once; these samples
/// never invoke private work or renew any signing authority. Nested phases are
/// separate observations and must not be added as total continuation latency.
#[test]
#[ignore = "maximum approval public-cost diagnosis; not a signing or G3 gate"]
fn tally_approval_delivery_maximum_public_cost() {
    let (members, layouts, _, psbt) = setup_threshold(3);
    let (psbt, wallet) = largest_payment(&members, &psbt);
    let mut f = approval_fixture_from_setup_with_supply((members, layouts, wallet, psbt), None, 96);
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let (checked, groups, review, act) = member_delivery(&mut f);
    assert_eq!(checked.profile().inputs, 32);
    assert_eq!(
        checked
            .manifest()
            .groups
            .iter()
            .map(|g| g.mask)
            .collect::<Vec<_>>(),
        [7, 11, 13, 19, 21, 25]
    );
    assert_eq!(groups, [7, 11, 19]);
    assert_eq!(
        act.plan
            .claims
            .iter()
            .map(|(_, mask)| mask.count_ones())
            .sum::<u32>(),
        96
    );
    let id = act.plan.id().unwrap();
    // Settle ordinary public maintenance before observing repeated public work.
    // No private continuation is entered by this diagnostic.
    f.members[1].maintain_proposals(f.now).unwrap();
    let dependency = f.members[1]
        .ledger
        .fixed_act(id)
        .unwrap()
        .dependencies
        .unwrap();
    let dependency_body = f.members[1].ledger.fixed_read(&dependency).unwrap();
    let (encoded_reference, dependency_encoded) = crate::store::blob_format::encode(
        dependency.history,
        dependency.execution,
        dependency.kind,
        &dependency_body,
    )
    .unwrap();
    assert_eq!(encoded_reference, dependency);
    let journal = f.members[1].ledger.fixed_test_journal().journal_bytes();
    let windows = f.members[1].ledger.nonce_windows().unwrap();
    let history = f.history.lock().unwrap().events.clone();
    for sample in 0..12 {
        macro_rules! measure {
            ($phase:literal, $body:expr) => {{
                let started = Instant::now();
                let value = std::hint::black_box($body);
                eprintln!(
                    "Maximum approval cost: sample={sample} phase={} work_us={}",
                    $phase,
                    started.elapsed().as_micros()
                );
                value
            }};
        }
        measure!("one-header-id", checked.manifest().offers[0].id()).unwrap();
        let claims = measure!("own-claims", checked.manifest().own_claims(1, &groups)).unwrap();
        assert_eq!(claims.into_iter().collect::<Vec<_>>(), act.plan.claims);
        let plan = measure!("checked-plan", checked.plan(1, &groups)).unwrap();
        assert_eq!(plan, act.plan);
        assert_eq!(measure!("plan-id", plan.id()).unwrap(), id);
        let heights = measure!("chain-height-inputs", f.members[1].tally_chain_heights())
            .unwrap()
            .unwrap();
        assert!(!heights.is_empty());
        let supply = measure!("own-supply-current", f.members[1].ledger.tally_supply()).unwrap();
        let mut split_heights = measure!(
            "own-supply-height-parse",
            supply
                .windows
                .values()
                .filter(|window| !window.retired)
                .map(|window| window.decoded().map(|offer| offer.header.created_height))
                .collect::<Result<std::collections::BTreeSet<_>, _>>()
        )
        .unwrap();
        assert_eq!(
            measure!(
                "own-supply-height-current",
                f.members[1].ledger.tally_own_creation_heights()
            )
            .unwrap(),
            split_heights
        );
        let member = &f.members[1];
        let policy = &member.tally.as_ref().unwrap().policy;
        split_heights.extend(
            measure!(
                "peer-supply-heights",
                member.ledger.tally_peer_creation_heights(
                    policy,
                    &member.stream,
                    member.identity.my_slot,
                )
            )
            .unwrap(),
        );
        measure!(
            "active-session-heights",
            member
                .ledger
                .tally_extend_session_creation_heights(policy, &mut split_heights)
        )
        .unwrap();
        assert_eq!(split_heights.into_iter().collect::<Vec<_>>(), heights);
        let (manifest_id, manifest_bytes) = measure!(
            "manifest-current-file",
            member.ledger.fixed_session_manifest_observation(&f.txid, 0)
        )
        .unwrap()
        .unwrap();
        assert_eq!(manifest_id, checked.id());
        let context = measure!(
            "manifest-current-context",
            member.fixed_context(&f.wallet, &checked.manifest().proposal.psbt, 0,)
        )
        .unwrap();
        assert!(context.matches_checked_context(&checked));
        let repeated = measure!(
            "manifest-current-check",
            member.fixed_checked_bytes(&f.wallet, &manifest_bytes, 0)
        )
        .unwrap();
        assert_eq!(repeated.id(), checked.id());
        measure!(
            "protocol-maintenance",
            f.members[1].maintain_proposals(f.now)
        )
        .unwrap();
        assert_eq!(
            measure!(
                "dependency-current-file",
                f.members[1].ledger.fixed_read(&dependency)
            )
            .unwrap(),
            dependency_body,
        );
        measure!(
            "dependency-byte-verification",
            crate::store::blob_format::verify(dependency.history, &dependency, &dependency_encoded,)
        )
        .unwrap();
        let uncached = measure!(
            "uncached-test-helper",
            f.members[1].fixed_held_session(&f.wallet, &f.txid)
        )
        .unwrap()
        .unwrap();
        assert_eq!(uncached.id(), checked.id());
        let current = measure!(
            "held-sessions-current",
            f.members[1].fixed_held_sessions(&f.wallet, &f.txid)
        )
        .unwrap();
        assert_eq!(current.len(), 1);
        let current = &current[0];
        assert_eq!(current.id(), checked.id());
        let current_review =
            measure!("review", f.members[1].review_motion(&f.wallet, &f.txid)).unwrap();
        assert!(current_review.same_immutable(&review));
        let again = measure!(
            "approval-delivery",
            f.members[1].tally_prepare_approval(&current_review, current, &groups, f.now)
        )
        .unwrap()
        .unwrap();
        assert_eq!(again, act);
        for (phase, work_us) in f.members[1].tally_test_approval_act_costs(current).unwrap() {
            eprintln!("Maximum approval cost: sample={sample} phase={phase} work_us={work_us}");
        }
        no_private(&f.members[1].ledger, id);
        assert!(capture.entries().is_empty());
        assert_eq!(f.members[1].ledger.nonce_windows().unwrap(), windows);
        assert_eq!(
            f.members[1].ledger.fixed_test_journal().journal_bytes(),
            journal
        );
        assert_eq!(f.history.lock().unwrap().events, history);
    }
    drop(f.members);
    for layout in f.layouts {
        std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
    }
}

#[path = "tally_dependency_sequence_tests.rs"]
mod maximum_sequences;
