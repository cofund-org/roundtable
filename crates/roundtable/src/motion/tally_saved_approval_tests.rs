//! Source-bound public verification of a genuinely saved nonce vector.
use super::*;
use crate::table::{fixed_signing, tally_signing::Inspection};

fn schemes() -> Vec<Scheme> {
    vec![Scheme::Musig2, Scheme::Frost]
}
fn fixture(scheme: Scheme, inputs: u8) -> Fixture {
    let (n, t) = if scheme == Scheme::Frost {
        (5, 3)
    } else {
        (3, 3)
    };
    let f = Fixture::new(scheme, n, t, inputs);
    saved(&f);
    f
}
fn begin(f: &Fixture) -> Inspection {
    Inspection::new(
        &f.ledger.borrow(),
        &f.checked,
        1,
        &own_groups(&f.checked, 1),
    )
    .unwrap()
    .expect("complete Saved vector")
}
fn step(f: &Fixture, job: &mut Inspection) -> Result<Poll<Act>, tally_signing::Error> {
    job.step(
        &f.ledger.borrow(),
        &f.checked,
        1,
        &own_groups(&f.checked, 1),
    )
}
fn finish(f: &Fixture, job: &mut Inspection) -> Act {
    for _ in 0..1024 {
        if let Poll::Ready(act) = step(f, job).unwrap() {
            return act;
        }
    }
    panic!("bounded public vector did not finish")
}
fn store(f: &Fixture, job: &mut Inspection) -> Act {
    let mut flight = f
        .ledger
        .borrow_mut()
        .prepare_fixed_approval(
            id(f),
            job.proof().unwrap(),
            journal_worker::Reservation::new().unwrap(),
        )
        .unwrap();
    let act = drain(&mut f.ledger.borrow_mut(), &mut flight).unwrap();
    job.saved(act.clone()).unwrap();
    act
}
fn path(f: &Fixture, reference: &crate::store::signing_blobs::BlobRef) -> std::path::PathBuf {
    f.layout
        .signing
        .join("objects")
        .join(event::lower_hex(&reference.digest))
}

#[test]
fn tally_public_approval_inspection_rechecks_current_sources_at_prefix_and_completion() {
    for scheme in schemes() {
        let f = fixture(scheme, 2);
        let private = private_entry_observer::Capture::start();
        let checks = approval_verification_observer::Capture::start();
        // Start without a stored approval, then test the stored-result path.
        for stored in [false, true] {
            if stored {
                let mut complete = begin(&f);
                finish(&f, &mut complete);
                store(&f, &mut complete);
            }
            let act = f.ledger.borrow().fixed_act(id(&f)).unwrap();
            let mut sources = vec![act.manifest.clone()];
            if let Some(result) = act.result.clone() {
                sources.push(result);
            }
            for reference in sources {
                for completed in [false, true] {
                    f.checked.observed_approvals.lock().unwrap().clear();
                    let mut job = begin(&f);
                    assert!(step(&f, &mut job).unwrap().is_pending());
                    assert!(job.proof().is_err(), "a valid prefix is not a proof");
                    if completed {
                        finish(&f, &mut job);
                    }
                    let file = path(&f, &reference);
                    let original = std::fs::read(&file).unwrap();
                    let mut damaged = original.clone();
                    *damaged.last_mut().unwrap() ^= 1;
                    let before = checks.count();
                    std::fs::write(&file, damaged).unwrap();
                    assert!(
                        step(&f, &mut job).is_err(),
                        "stored={stored} completed={completed}"
                    );
                    assert_eq!(
                        checks.count(),
                        before,
                        "changed source reached another partial"
                    );
                    std::fs::write(&file, original).unwrap();
                    drop(job);
                    let mut retry = begin(&f);
                    assert_eq!(finish(&f, &mut retry), act);
                    assert_eq!(f.ledger.borrow().fixed_act(id(&f)).unwrap(), act);
                    assert!(private.entries().is_empty());
                }
            }
        }
    }
}

#[test]
fn tally_public_approval_inspection_rejects_changed_context_groups_and_handoff() {
    for scheme in schemes() {
        let mut f = fixture(scheme, 2);
        let private = private_entry_observer::Capture::start();
        let checks = approval_verification_observer::Capture::start();
        let mut job = begin(&f);
        assert!(step(&f, &mut job).unwrap().is_pending());
        let before = checks.count();
        f.checked.facts[0] ^= 1;
        assert!(step(&f, &mut job).is_err());
        assert_eq!(checks.count(), before);
        f.checked.facts[0] ^= 1;
        drop(job);
        let mut job = begin(&f);
        assert!(step(&f, &mut job).unwrap().is_pending());
        let before = checks.count();
        let mut groups = own_groups(&f.checked, 1);
        groups.pop();
        assert!(job
            .step(&f.ledger.borrow(), &f.checked, 1, &groups)
            .is_err());
        assert_eq!(checks.count(), before);
        drop(job);
        let mut ready = begin(&f);
        finish(&f, &mut ready);
        let mut other = begin(&f);
        finish(&f, &mut other);
        let valid = store(&f, &mut ready);
        let mut wrong = valid.clone();
        wrong.txid[0] ^= 1;
        assert!(
            other.saved(wrong).is_err(),
            "save receipt changed immutable act data"
        );
        other.saved(valid.clone()).unwrap();
        assert_eq!(finish(&f, &mut other), valid);
        assert!(other.into_proof([0; 32]).is_err());
        let mut ready = begin(&f);
        finish(&f, &mut ready);
        assert!(ready.into_proof(id(&f)).is_ok());
        assert!(private.entries().is_empty());
    }
}

#[test]
fn tally_public_approval_verified_queue_rechecks_facts_bytes_and_chain() {
    for scheme in schemes() {
        let f = fixture(scheme, 2);
        let private = private_entry_observer::Capture::start();
        let mut job = begin(&f);
        finish(&f, &mut job);
        let act = store(&f, &mut job);
        let mut proof = job.into_proof(id(&f)).unwrap();
        let checks = approval_verification_observer::Capture::start();
        let queue = |f: &Fixture, proof: &VerifiedApproval| {
            fixed_signing::queue_verified_approval(
                &mut f.ledger.borrow_mut(),
                &f.checked,
                id(f),
                &f.stream,
                &SealKey(f.rig.owners[1]),
                &f.publisher,
                &[3; 32],
                1000,
                &mut FixedEntropy(51),
                proof,
            )
        };
        proof.facts[0] ^= 1;
        assert!(
            queue(&f, &proof).is_err(),
            "proof from different facts was accepted"
        );
        proof.facts[0] ^= 1;
        let file = path(&f, act.result.as_ref().unwrap());
        let original = std::fs::read(&file).unwrap();
        let mut damaged = original.clone();
        *damaged.last_mut().unwrap() ^= 1;
        std::fs::write(&file, damaged).unwrap();
        assert!(
            queue(&f, &proof).is_err(),
            "cached proof hid a changed protected result"
        );
        std::fs::write(file, original).unwrap();
        let txid = f.checked.manifest.proposal.txid().unwrap();
        f.ledger.borrow().musig2_chain_checked(txid, false);
        assert_eq!(queue(&f, &proof), Err(fixed_signing::Error::Chain));
        assert_eq!(f.ledger.borrow().fixed_act(id(&f)).unwrap(), act);
        f.ledger.borrow().musig2_chain_checked(txid, true);
        let event = queue(&f, &proof).unwrap();
        assert_eq!(queue(&f, &proof).unwrap(), event);
        assert!(f.ledger.borrow().fixed_delivery_projected(id(&f)).unwrap());
        assert_eq!(
            checks.count(),
            0,
            "publication repeated verified mathematics"
        );
        assert!(private.entries().is_empty());
    }
}

#[test]
#[ignore = "100 maximum public-vector samples; not the full Member/native G3 gate"]
fn tally_maximum_saved_approval_inspection_cost() {
    for scheme in schemes() {
        let (n, t, profile) = if scheme == Scheme::Frost {
            (5, 3, "frost-3of5")
        } else {
            (20, 20, "musig2-20of20")
        };
        let f = Fixture::new(scheme, n, t, 32);
        let count = saved(&f);
        assert_eq!(count, if scheme == Scheme::Frost { 96 } else { 32 });
        let private = private_entry_observer::Capture::start();
        let checks = approval_verification_observer::Capture::start();
        for stored in [false, true] {
            if stored {
                let mut job = begin(&f);
                finish(&f, &mut job);
                store(&f, &mut job);
            }
            for sample in 0..100 {
                f.checked.observed_approvals.lock().unwrap().clear();
                let before = checks.count();
                let start = Instant::now();
                let mut job = begin(&f);
                let setup = start.elapsed().as_micros();
                let mut slowest = 0;
                for ordinal in 0..count {
                    let before = checks.count();
                    let start = Instant::now();
                    let value = step(&f, &mut job).unwrap();
                    slowest = slowest.max(start.elapsed().as_micros());
                    assert_eq!(checks.count() - before, 1);
                    assert_eq!(value.is_ready(), ordinal + 1 == count);
                }
                assert_eq!(checks.count() - before, count);
                let before = checks.count();
                let start = Instant::now();
                assert!(step(&f, &mut job).unwrap().is_ready());
                let ready = start.elapsed().as_micros();
                assert_eq!(checks.count(), before);
                assert!(private.entries().is_empty());
                for (phase, work_us) in [("start", setup), ("step-max", slowest), ("ready", ready)]
                {
                    eprintln!("Saved inspection cost: profile={profile} stored={stored} sample={sample} phase={phase} work_us={work_us}");
                }
            }
        }
    }
}
