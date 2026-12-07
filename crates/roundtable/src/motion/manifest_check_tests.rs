use super::tally_manifest_tests::tally_proposal;
use super::*;
use std::task::Poll;

// The previous synchronous implementation is an independent compatibility
// oracle for error ordering and complete public output. No private calls here.
fn reference(context: &Context, manifest: Manifest, author: u8) -> Result<Checked, Error> {
    context.proposal_matches(&manifest.proposal)?;
    manifest
        .verify_offers(&context.profile, author)
        .map_err(|_| Error::Proof)?;
    let mut sessions = BTreeMap::new();
    for group in &manifest.groups {
        for (index, input) in group.inputs.iter().enumerate() {
            let nonces = manifest
                .nonce_map(group.mask, index as u8, context.profile.proposer)
                .map_err(|_| Error::Binding)?;
            let session = context.session(group.mask, index as u8, &nonces)?;
            session.verify(context.profile.proposer, input.proposer_partial)?;
            sessions.insert((group.mask, index as u8), session);
        }
    }
    let id = manifest.id().map_err(|_| Error::Encoding)?;
    Ok(Checked {
        manifest_bytes: manifest.encode().map_err(|_| Error::Encoding)?,
        manifest,
        profile: context.profile.clone(),
        facts: context.facts,
        payment_facts: context.payment_facts,
        baseline: context.baseline,
        canonical: context.canonical.clone(),
        id,
        sessions,
        observed_approvals: Default::default(),
    })
}

fn cases() -> Vec<(Scheme, u8, u8)> {
    vec![(Scheme::Musig2, 20, 20), (Scheme::Frost, 5, 3)]
}

#[test]
fn manifest_check_steps_preserve_maximum_public_proofs_and_final_signatures() {
    for (scheme, members, threshold) in cases() {
        let mut rig = fixture(scheme, members, threshold, 0, 32);
        let (policy, original) = tally_proposal(&mut rig);
        let approvals = (1..members)
            .map(|seat| (seat, approve(&mut rig, &original, seat)))
            .collect::<Vec<_>>();
        assert!(rig.nonces.is_empty());
        let capture = private_entry_observer::Capture::start();
        let oracle = reference(&rig.context, original.manifest().clone(), 0).unwrap();
        let mut job = rig
            .context
            .begin_check_tally(original.manifest().clone(), 0, &policy)
            .unwrap();
        let components = original.manifest().groups.len() * 32;
        for _ in 0..original.manifest().offers.len() + components + 1 {
            assert!(matches!(job.step(), Ok(Poll::Pending)));
        }
        let result = match job.step().unwrap() {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("missing final proof"),
        };
        assert!(
            matches!(job.step(), Err(Error::Binding)),
            "completion is single delivery"
        );
        assert!(rig.context.matches_checked_context(&result));
        assert_eq!(
            result.manifest().encode().unwrap(),
            oracle.manifest().encode().unwrap()
        );
        assert_eq!(result.id(), oracle.id());
        let verify = |checked: &Checked| {
            approvals
                .iter()
                .map(|(seat, approval)| checked.verify_approval(approval.clone(), *seat).unwrap())
                .collect::<Vec<_>>()
        };
        let signatures = result.aggregate(&verify(&result)).unwrap().unwrap();
        assert_eq!(
            Some(signatures.clone()),
            oracle.aggregate(&verify(&oracle)).unwrap()
        );
        verify_final(&rig.context, &signatures);
        assert!(capture.entries().is_empty());
    }
}

#[test]
fn manifest_admission_checks_one_offer_per_turn_and_alias_refusal_is_atomic() {
    for (scheme, members, threshold) in cases() {
        let mut rig = fixture(scheme, members, threshold, 0, 2);
        let (policy, original) = tally_proposal(&mut rig);
        let capture = private_entry_observer::Capture::start();
        let mut manifest = original.manifest().clone();
        let last = manifest.offers.len() - 1;
        let sign_protocol::ManifestOffer::Tally(offer) = &mut manifest.offers[last] else {
            panic!("expected a Tally public offer")
        };
        offer.signature[0] ^= 1;
        let mut work = rig.context.begin_check_tally(manifest, 0, &policy).unwrap();
        assert!(work.step().unwrap().is_pending()); // Layout alone.
        for _ in 0..last {
            assert!(work.step().unwrap().is_pending());
        }
        assert!(matches!(work.step(), Err(Error::Proof)));
        assert!(matches!(work.step(), Err(Error::Binding)));

        let m = original.manifest();
        let mask = m.groups[0].mask;
        let nonces = m.nonce_map(mask, 0, 0).unwrap();
        let (seat, nonce) = nonces.last().unwrap();
        let mut seen = BTreeSet::from([(*seat, *nonce)]);
        let before = seen.clone();
        assert_eq!(
            m.unique_nonce_map(mask, 0, 0, &mut seen),
            Err(sign_protocol::Error::Proof)
        );
        assert_eq!(seen, before);
        assert!(capture.entries().is_empty());
    }
}

#[test]
fn manifest_check_refusals_drop_partial_progress_and_cannot_resume() {
    for (scheme, members, threshold) in cases() {
        let mut rig = fixture(scheme, members, threshold, 0, 2);
        let (policy, original) = tally_proposal(&mut rig);
        let mut variants = Vec::new();
        let mut corrupt = original.manifest().clone();
        corrupt
            .groups
            .last_mut()
            .unwrap()
            .inputs
            .last_mut()
            .unwrap()
            .proposer_partial = [255; 32];
        variants.push(corrupt);
        let mut empty = original.manifest().clone();
        empty.groups.clear();
        variants.push(empty);
        let mut alias = original.manifest().clone();
        alias.groups[0].inputs[1].proposer_nonce = alias.groups[0].inputs[0].proposer_nonce;
        variants.push(alias);
        // A bad early partial cannot mask a later alias, even when the
        // original verifier now reaches those checks on different turns.
        let mut mixed = original.manifest().clone();
        mixed.groups[0].inputs[0].proposer_partial = [255; 32];
        mixed.groups[0].inputs[1].proposer_nonce = mixed.groups[0].inputs[0].proposer_nonce;
        variants.push(mixed);
        let mut owner = original.manifest().clone();
        owner.proposal.proposer = 1;
        variants.push(owner);
        let capture = private_entry_observer::Capture::start();
        for manifest in variants {
            let expected = reference(&rig.context, manifest.clone(), 0).err().unwrap();
            let turns = 2
                + manifest.offers.len()
                + manifest
                    .groups
                    .iter()
                    .map(|g| g.inputs.len())
                    .sum::<usize>();
            let mut work = rig.context.begin_check_tally(manifest, 0, &policy).unwrap();
            let mut stopped = false;
            for _ in 0..turns {
                match work.step() {
                    Ok(Poll::Pending) => {}
                    Ok(Poll::Ready(_)) => panic!("partial verification escaped"),
                    Err(error) => {
                        assert_eq!(error, expected);
                        stopped = true;
                        break;
                    }
                }
            }
            assert!(stopped);
            assert!(matches!(work.step(), Err(Error::Binding)));
        }
        assert!(capture.entries().is_empty());
    }
}

#[test]
fn manifest_check_owns_original_public_context_without_renewing_authority() {
    let mut rig = fixture(Scheme::Musig2, 2, 2, 0, 2);
    let (policy, original) = tally_proposal(&mut rig);
    let capture = private_entry_observer::Capture::start();
    let mut abandoned = rig
        .context
        .begin_check_tally(original.manifest().clone(), 0, &policy)
        .unwrap();
    assert!(matches!(abandoned.step(), Ok(Poll::Pending)));
    assert!(matches!(abandoned.step(), Ok(Poll::Pending)));
    drop(abandoned);
    let mut job = rig
        .context
        .begin_check_tally(original.manifest().clone(), 0, &policy)
        .unwrap();
    assert!(matches!(job.step(), Ok(Poll::Pending)));
    rig.context.facts[0] ^= 1;
    let result = loop {
        if let Poll::Ready(v) = job.step().unwrap() {
            break v;
        }
    };
    assert_eq!(result.facts(), original.facts());
    assert!(
        !rig.context.matches_checked_context(&result),
        "the host must reject stale adoption"
    );
    assert!(capture.entries().is_empty());
}
