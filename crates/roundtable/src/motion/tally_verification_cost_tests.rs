//! Pure public-work diagnosis; no timing thresholds or application qualification.
use super::tally_manifest_tests::{preprocessing, tally_proposal};
use super::tally_supply_tests::chain_view;
use super::*;

fn compare_plans(checked: &Checked) {
    assert_eq!(checked.id(), checked.manifest().id().unwrap());
    let groups = checked
        .manifest()
        .groups
        .iter()
        .map(|g| g.mask)
        .collect::<Vec<_>>();
    let mut selections = (0..1usize << groups.len())
        .map(|bits| {
            groups
                .iter()
                .enumerate()
                .filter_map(|(i, group)| (bits & (1 << i) != 0).then_some(*group))
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    let mut reversed = groups.clone();
    reversed.reverse();
    selections.extend([reversed, vec![groups[0], groups[0]], vec![0], vec![1 << 20]]);
    let authors = (0..checked.profile().owners.len() as u8 + 1).chain([20, 255]);
    let mut accepted = 0;
    let mut refused = 0;
    for author in authors {
        for selected in &selections {
            // Independent oracle: the unchanged portable protocol recomputes
            // its identity from canonical bytes on every call.
            let reference = checked
                .manifest()
                .plan(checked.facts(), author, selected)
                .map_err(|_| Error::Binding);
            let actual = checked.plan(author, selected);
            assert_eq!(actual, reference, "author={author} groups={selected:?}");
            match actual {
                Ok(plan) => {
                    assert!(plan.matches_manifest(checked.manifest()));
                    assert_eq!(plan.id(), reference.unwrap().id());
                    accepted += 1;
                }
                Err(_) => refused += 1,
            }
        }
    }
    assert!(accepted > 0 && refused > 0);
}

fn plan_cases() -> Vec<(Scheme, u8, u8, u8)> {
    vec![
        (Scheme::Musig2, 2, 2, 1),
        (Scheme::Frost, 5, 3, 0),
        (Scheme::Frost, 5, 3, 4),
    ]
}

#[test]
fn checked_identity_plans_match_canonical_legacy_selections() {
    for (scheme, members, threshold, proposer) in plan_cases() {
        let rig = fixture(scheme, members, threshold, proposer, 2);
        compare_plans(&propose(&rig));
    }
}

#[test]
fn checked_identity_plans_match_canonical_tally_selections() {
    for (scheme, members, threshold, proposer) in plan_cases() {
        let mut rig = fixture(scheme, members, threshold, proposer, 2);
        let (_, checked) = tally_proposal(&mut rig);
        compare_plans(&checked);
    }
}

#[test]
fn checked_context_reuse_binds_canonical_metadata_beyond_signing_facts() {
    for (scheme, members, threshold, proposer) in plan_cases() {
        let mut rig = fixture(scheme, members, threshold, proposer, 2);
        let (_, checked) = tally_proposal(&mut rig);
        assert!(rig.context.matches_checked_context(&checked));
        let facts = rig.context.facts();
        let key = bitcoin::psbt::raw::Key {
            type_value: 0xff,
            key: vec![1],
        };
        rig.context.canonical.unknown.insert(key.clone(), vec![2]);
        assert_eq!(
            rig.context.facts(),
            facts,
            "PSBT metadata is outside signing facts"
        );
        assert!(!rig.context.matches_checked_context(&checked));
        rig.context.canonical.unknown.remove(&key);
        assert!(rig.context.matches_checked_context(&checked));
        rig.context.facts[0] ^= 1;
        assert!(!rig.context.matches_checked_context(&checked));
        rig.context.facts[0] ^= 1;
        rig.context.profile.configuration[0] ^= 1;
        assert!(!rig.context.matches_checked_context(&checked));
    }
}

#[test]
#[ignore = "diagnostic; twelve public verification samples, not a performance gate"]
fn tally_public_verification_cost() {
    let mut rig = fixture(Scheme::Frost, 5, 3, 0, 2);
    // Match the native two-input, one-group shape while retaining full
    // 32-position published windows, including positions this plan never uses.
    rig.layout.retain(|group| group.mask == 7);
    rig.offers.truncate(2);
    for offer in &mut rig.offers {
        offer.descriptor.count = 32;
    }
    let (policy, offers) = preprocessing(&mut rig);
    let prepared = rig
        .context
        .prepare_tally_proposal(
            rig.proposal.clone(),
            offers,
            rig.layout.clone(),
            &policy,
            &chain_view(100, &[100]),
        )
        .unwrap();
    let checked = rig
        .context
        .produce(&prepared, rig.keys.secret(0), &mut FixedEntropy(7))
        .unwrap();
    let approval = approve(&mut rig, &checked, 1);
    let bytes = checked.manifest().encode().unwrap();
    assert_eq!(checked.manifest().groups.len(), 1);
    assert_eq!(checked.profile().inputs, 2);
    assert!(checked
        .manifest()
        .offers
        .iter()
        .all(|offer| offer.count() == 32));
    let expected = checked.manifest().plan(checked.facts(), 1, &[7]).unwrap();

    // Private production happens only above. These repetitions use public
    // bytes and existing verification routines, never a secret nonce again.
    for sample in 0..12 {
        macro_rules! measure {
            ($phase:literal, $body:expr) => {{
                let started = std::time::Instant::now();
                let value = $body;
                eprintln!(
                    "Public proof cost: sample={sample} phase={} work_us={}",
                    $phase,
                    started.elapsed().as_micros()
                );
                value
            }};
        }
        let decoded = measure!("decode", Manifest::decode(&bytes)).unwrap();
        let verified = measure!("check", rig.context.check_tally(decoded, 0, &policy)).unwrap();
        assert_eq!(verified.id(), checked.id());
        assert_eq!(
            measure!("identity", verified.manifest().id()).unwrap(),
            verified.id()
        );
        let plan = measure!("plan", verified.plan(1, &[7])).unwrap();
        assert_eq!(plan, expected);
        measure!("approval", verified.verify_approval(approval.clone(), 1)).unwrap();
    }
}

#[test]
#[ignore = "opt-in maximum public-unit measurements; no native lifecycle or private-entry qualification"]
fn tally_maximum_public_verification_cost() {
    for (name, scheme, members, threshold, groups, components) in [
        ("frost-3of5", Scheme::Frost, 5, 3, 6, 96),
        ("musig2-20of20", Scheme::Musig2, 20, 20, 1, 32),
    ] {
        let mut rig = fixture(scheme, members, threshold, 0, 32);
        let (policy, offers) = preprocessing(&mut rig);
        let prepare = |rig: &Rig| {
            rig.context.prepare_tally_proposal(
                rig.proposal.clone(),
                offers.clone(),
                rig.layout.clone(),
                &policy,
                &chain_view(100, &[100]),
            )
        };
        let prepared = prepare(&rig).unwrap();
        // Private setup happens exactly once for each independent scheme.
        // Approval takes each owned nonce out of the fixture. No sample loop
        // creates, restores, signs with, or reuses a secret nonce.
        let checked = rig
            .context
            .produce(&prepared, rig.keys.secret(0), &mut FixedEntropy(7))
            .unwrap();
        let approvals = (1..members)
            .map(|author| (author, approve(&mut rig, &checked, author)))
            .collect::<Vec<_>>();
        assert!(rig.nonces.is_empty());
        let verified_approvals = approvals
            .iter()
            .map(|(author, approval)| checked.verify_approval(approval.clone(), *author).unwrap())
            .collect::<Vec<_>>();
        let expected_signatures = checked.aggregate(&verified_approvals).unwrap().unwrap();
        verify_final(&rig.context, &expected_signatures);
        let bytes = checked.manifest().encode().unwrap();
        let author_groups = own_groups(&checked, 1);
        let expected_plan = checked.plan(1, &author_groups).unwrap();
        assert_eq!(checked.profile().inputs, 32);
        assert_eq!(checked.manifest().groups.len(), groups);
        assert_eq!(author_groups.len() * 32, components);
        assert!(checked
            .manifest()
            .offers
            .iter()
            .all(|offer| offer.count() == 32));
        if scheme == Scheme::Frost {
            assert_eq!(
                checked
                    .manifest()
                    .groups
                    .iter()
                    .map(|group| group.mask)
                    .collect::<Vec<_>>(),
                [7, 11, 13, 19, 21, 25]
            );
        }
        eprintln!("Maximum public fixture: profile={name} inputs=32 groups={groups} components={components} manifest_bytes={} samples=100", bytes.len());
        for sample in 0..100 {
            macro_rules! measure {
                ($phase:literal, $body:expr) => {{
                    let started = std::time::Instant::now();
                    let value = std::hint::black_box($body);
                    eprintln!(
                        "Maximum public cost: profile={name} sample={sample} phase={} work_us={}",
                        $phase,
                        started.elapsed().as_micros()
                    );
                    value
                }};
            }
            let next_prepared = measure!("prepare", prepare(&rig)).unwrap();
            assert_eq!(next_prepared.template, prepared.template);
            let decoded = measure!("decode", Manifest::decode(&bytes)).unwrap();
            let verified = measure!("check", rig.context.check_tally(decoded, 0, &policy)).unwrap();
            assert_eq!(verified.id(), checked.id());
            let mut job = measure!(
                "check-start",
                rig.context
                    .begin_check_tally(checked.manifest().clone(), 0, &policy)
            )
            .unwrap();
            let mut longest = 0;
            let mut phases = [0; 3];
            let offer_steps = verified.manifest().offers.len();
            let mut component_ordinal = 0;
            let mut worst_ordinal = 0;
            let mut worst_component = [0; 3];
            let mut steps = 0;
            let stepped = loop {
                let start = std::time::Instant::now();
                let mut marks = [None; 4];
                let value = job.step_with_component_boundaries(|boundary| {
                    let previous = marks[boundary as usize].replace(std::time::Instant::now());
                    assert!(previous.is_none());
                });
                let elapsed = start.elapsed().as_micros();
                let value = value.unwrap();
                let phase = if steps <= offer_steps {
                    0 // Layout and individual owner offers precede component work.
                } else if value.is_ready() {
                    2 // Identity is the single terminal step.
                } else {
                    1 // Maximum of all individual component steps.
                };
                if phase == 1 {
                    let marks = marks.map(|mark| mark.expect("every component boundary"));
                    if elapsed >= phases[phase] {
                        worst_ordinal = component_ordinal;
                        for i in 0..3 {
                            worst_component[i] = (marks[i + 1] - marks[i]).as_micros();
                        }
                        assert!(worst_component.iter().sum::<u128>() <= elapsed);
                    }
                    component_ordinal += 1;
                } else {
                    assert!(marks.iter().all(Option::is_none));
                }
                phases[phase] = phases[phase].max(elapsed);
                longest = longest.max(elapsed);
                steps += 1;
                if let std::task::Poll::Ready(value) = value {
                    break value;
                }
            };
            assert_eq!(component_ordinal, groups * 32);
            assert_eq!(steps, groups * 32 + offer_steps + 2);
            assert_eq!(longest, *phases.iter().max().unwrap());
            eprintln!("Maximum public cost: profile={name} sample={sample} phase=check-step-max work_us={longest}");
            // Detail is emitted outside every measured region. These public
            // phases explain the maximum; they never replace its gate or omit
            // an outlier. No additional private setup or signing is performed.
            eprintln!("Maximum public check detail: profile={name} sample={sample} admission_us={} component_max_us={} identity_us={} steps={steps} offers={offer_steps}", phases[0], phases[1], phases[2]);
            eprintln!("Maximum public component detail: profile={name} sample={sample} ordinal={worst_ordinal} work_us={} nonces_us={} session_us={} partial_us={}", phases[1], worst_component[0], worst_component[1], worst_component[2]);
            assert_eq!(stepped.id(), checked.id());
            assert_eq!(
                measure!("identity", verified.manifest().id()).unwrap(),
                verified.id()
            );
            assert_eq!(
                measure!("plan", verified.plan(1, &author_groups)).unwrap(),
                expected_plan
            );
            measure!(
                "approval",
                verified.verify_approval(approvals[0].1.clone(), 1)
            )
            .unwrap();
            assert_eq!(
                measure!("aggregate", verified.aggregate(&verified_approvals))
                    .unwrap()
                    .unwrap(),
                expected_signatures
            );
            let mut approval_job = measure!(
                "approval-start",
                ApprovalCheck::new(&verified, approvals[0].1.clone(), 1)
            )
            .unwrap();
            let mut longest = 0;
            let mut steps = 0;
            let proof = loop {
                let start = std::time::Instant::now();
                let status = approval_job.step();
                longest = longest.max(start.elapsed().as_micros());
                steps += 1;
                if let std::task::Poll::Ready(proof) = status.unwrap() {
                    break proof;
                }
            };
            assert_eq!(steps, components);
            assert_eq!(proof.approval(), &approvals[0].1);
            assert_eq!(proof.facts(), verified.facts());
            eprintln!("Maximum public cost: profile={name} sample={sample} phase=approval-step-max work_us={longest}");
            let mut aggregation = measure!(
                "aggregate-start",
                Aggregation::new(&verified, &verified_approvals)
            )
            .unwrap();
            let mut longest = 0;
            let mut steps = 0;
            let complete = loop {
                let start = std::time::Instant::now();
                let value = aggregation.step_completion();
                let elapsed = start.elapsed().as_micros();
                longest = longest.max(elapsed);
                steps += 1;
                if let std::task::Poll::Ready(result) = value.unwrap() {
                    break result.unwrap();
                }
            };
            assert_eq!(steps, usize::from(verified.profile().inputs));
            assert_eq!(complete.wallet(), verified.profile().wallet);
            assert_eq!(complete.configuration(), verified.profile().configuration);
            assert_eq!(complete.baseline(), verified.baseline());
            let signatures: Vec<_> = complete
                .psbt()
                .inputs
                .iter()
                .map(|input| input.tap_key_sig.unwrap().signature.serialize())
                .collect();
            assert_eq!(signatures, expected_signatures);
            eprintln!("Maximum public cost: profile={name} sample={sample} phase=aggregate-step-max work_us={longest}");
        }
    }
}

#[test]
fn progressive_public_aggregation_keeps_original_complete_groups_both_schemes() {
    use std::{sync::Arc, task::Poll};
    for (scheme, members, threshold, proposer) in plan_cases() {
        let mut rig = fixture(scheme, members, threshold, proposer, 3);
        let (_, checked) = tally_proposal(&mut rig);
        let checked = Arc::new(checked);
        let proofs = (0..members)
            .filter(|seat| *seat != proposer)
            .map(|seat| {
                let a = approve(&mut rig, &checked, seat);
                checked.verify_approval(a, seat).unwrap()
            })
            .collect::<Vec<_>>();
        let expected = checked.aggregate(&proofs).unwrap().unwrap();
        verify_final(&rig.context, &expected);
        let mut final_work = Aggregation::new(Arc::clone(&checked), &proofs).unwrap();
        assert!(final_work.step_completion().unwrap().is_pending());
        assert!(final_work.step_completion().unwrap().is_pending());
        let Poll::Ready(Some(complete)) = final_work.step_completion().unwrap() else {
            panic!("three verified inputs required");
        };
        assert_eq!(complete.wallet(), checked.profile().wallet);
        assert_eq!(complete.configuration(), checked.profile().configuration);
        assert_eq!(complete.baseline(), checked.baseline());
        let signed: Vec<_> = complete
            .psbt()
            .inputs
            .iter()
            .map(|i| i.tap_key_sig.unwrap().signature.serialize())
            .collect();
        assert_eq!(signed, expected);
        assert!(matches!(final_work.step_completion(), Err(Error::Binding)));
        let mut pending = Aggregation::new(Arc::clone(&checked), &proofs).unwrap();
        assert!(pending.step().unwrap().is_pending());
        assert!(pending.step().unwrap().is_pending());
        assert_eq!(pending.step().unwrap(), Poll::Ready(Some(expected)));
        assert_eq!(pending.step(), Err(Error::Binding));
        let mut missing = Aggregation::new(Arc::clone(&checked), &[]).unwrap();
        assert_eq!(missing.step().unwrap(), Poll::Ready(None));
        assert_eq!(missing.step(), Err(Error::Binding));
        let mut dropped = Aggregation::new(&*checked, &proofs).unwrap();
        assert!(dropped.step().unwrap().is_pending());
        drop(dropped);
        let mut different = proofs[0].approval.clone();
        different.manifest[0] ^= 1;
        let foreign = VerifiedApproval {
            approval: different,
            facts: proofs[0].facts,
        };
        assert!(matches!(
            Aggregation::new(&*checked, &[foreign]),
            Err(Error::Binding)
        ));
        let foreign = VerifiedApproval {
            approval: proofs[0].approval.clone(),
            facts: [0; 32],
        };
        assert!(matches!(
            Aggregation::new(&*checked, &[foreign]),
            Err(Error::Binding)
        ));
        let mut conflicting = proofs[0].approval.clone();
        conflicting.contributions[0].partials[0][0] ^= 1;
        let duplicates = [
            VerifiedApproval {
                approval: proofs[0].approval.clone(),
                facts: proofs[0].facts,
            },
            VerifiedApproval {
                approval: conflicting,
                facts: proofs[0].facts,
            },
        ];
        assert!(matches!(
            Aggregation::new(&*checked, &duplicates),
            Err(Error::Proof)
        ));
    }
}

#[test]
fn observed_approval_requires_current_author_and_identical_full_vector() {
    for (scheme, members, threshold, proposer) in plan_cases() {
        let mut rig = fixture(scheme, members, threshold, proposer, 3);
        let (policy, checked) = tally_proposal(&mut rig);
        let author = if proposer == 0 { 1 } else { 0 };
        let approval = approve(&mut rig, &checked, author);
        checked
            .verify_observed_approval(approval.clone(), author)
            .unwrap();

        for _ in 0..3 {
            let proof = checked
                .verify_observed_approval(approval.clone(), author)
                .unwrap();
            assert_eq!(proof.approval(), &approval);
            assert_eq!(proof.facts(), checked.facts());
        }
        assert!(checked
            .verify_observed_approval(approval.clone(), proposer)
            .is_err());
        let mut foreign = approval.clone();
        foreign.manifest[0] ^= 1;
        assert!(checked.verify_observed_approval(foreign, author).is_err());
        let mut broken = approval.clone();
        broken.contributions[0].partials[2][0] ^= 1;
        assert!(checked.verify_observed_approval(broken, author).is_err());
        if approval.contributions.len() > 1 {
            let mut subset = approval.clone();
            subset.contributions.pop();
            let proof = checked
                .verify_observed_approval(subset.clone(), author)
                .unwrap();
            assert_eq!(proof.approval(), &subset);
            assert_eq!(checked.observed_approvals.lock().unwrap().len(), 1);
            assert_eq!(
                checked.observed_approvals.lock().unwrap().get(&author),
                Some(&subset)
            );
        }
        let independently_checked = rig
            .context
            .check_tally(checked.manifest().clone(), proposer, &policy)
            .unwrap();
        assert!(independently_checked
            .observed_approvals
            .lock()
            .unwrap()
            .is_empty());
    }
}

#[test]
fn progressive_approval_checks_all_original_partials_before_attribution() {
    use std::{sync::Arc, task::Poll};
    for (scheme, members, threshold, proposer) in plan_cases() {
        let mut rig = fixture(scheme, members, threshold, proposer, 3);
        let (_, checked) = tally_proposal(&mut rig);
        let checked = Arc::new(checked);
        let author = if proposer == 0 { 1 } else { 0 };
        let approval = approve(&mut rig, &checked, author);
        let mut vectors = vec![approval.clone()];
        if approval.contributions.len() > 1 {
            let mut subset = approval.clone();
            subset.contributions.remove(0);
            vectors.push(subset);
        }
        for vector in vectors {
            let count = vector
                .contributions
                .iter()
                .map(|group| group.partials.len())
                .sum::<usize>();
            let mut work =
                ApprovalCheck::new(Arc::clone(&checked), vector.clone(), author).unwrap();
            for _ in 1..count {
                assert!(work.step().unwrap().is_pending());
            }
            let Poll::Ready(proof) = work.step().unwrap() else {
                panic!("missing complete proof")
            };
            assert_eq!(proof.approval(), &vector);
            assert_eq!(proof.facts(), checked.facts());
            assert!(matches!(work.step(), Err(Error::Binding)));

            let mut corrupt = vector;
            corrupt
                .contributions
                .last_mut()
                .unwrap()
                .partials
                .last_mut()
                .unwrap()[0] ^= 1;
            let mut bad = ApprovalCheck::new(Arc::clone(&checked), corrupt, author).unwrap();
            for _ in 1..count {
                assert!(bad.step().unwrap().is_pending());
            }
            assert!(bad.step().is_err());
            assert!(matches!(bad.step(), Err(Error::Binding)));
        }
        assert!(matches!(
            ApprovalCheck::new(&*checked, approval.clone(), proposer),
            Err(Error::Binding)
        ));
        let mut foreign = approval;
        foreign.manifest[0] ^= 1;
        assert!(matches!(
            ApprovalCheck::new(&*checked, foreign, author),
            Err(Error::Binding)
        ));
    }
}

#[test]
fn progressive_approval_cursor_rejects_context_changes_after_a_valid_prefix() {
    for (scheme, members, threshold, proposer) in plan_cases() {
        let mut rig = fixture(scheme, members, threshold, proposer, 3);
        let (policy, checked) = tally_proposal(&mut rig);
        let author = if proposer == 0 { 1 } else { 0 };
        let approval = approve(&mut rig, &checked, author);
        for changed in 0..6 {
            let mut work = ApprovalCursor::new(&checked, approval.clone(), author).unwrap();
            assert!(work.step(&checked).unwrap().is_pending());
            let mut current = rig
                .context
                .check_tally(checked.manifest().clone(), proposer, &policy)
                .unwrap();
            // A newly resolved equivalent context is allowed; it need not have
            // the old allocation address or the old public observation cache.
            assert!(work.step(&current).unwrap().is_pending());
            match changed {
                0 => current.id[0] ^= 1,
                1 => current.profile.configuration[0] ^= 1,
                2 => current.facts[0] ^= 1,
                3 => current.payment_facts[0] ^= 1,
                4 => current.baseline[0] ^= 1,
                _ => current.canonical.unsigned_tx.output[0].value = bitcoin::Amount::ZERO,
            }
            assert!(matches!(work.step(&current), Err(Error::Binding)));
            assert!(
                matches!(work.step(&checked), Err(Error::Binding)),
                "restoring the context cannot revive a consumed prefix"
            );
        }
    }
}
