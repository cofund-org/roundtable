//! Admitted proposals can require heights absent from the local proposer pool.
use super::*;
use crate::motion::sign_protocol::ManifestOffer;

fn session_reference_guards(musig: bool) {
    use crate::store::orderings::{admission, tally_session_evidence};
    let f = heterogeneous(musig);
    let member = &f.members[1];
    let policy = member.ledger.tally_policy().unwrap().unwrap();
    let (_, body) = member
        .ledger
        .fixed_session_manifest_observation(&f.txid, 0)
        .unwrap()
        .unwrap();
    let manifest = crate::motion::sign_protocol::Manifest::decode(&body).unwrap();
    let mut expected = std::collections::BTreeMap::<u8, BTreeSet<[u8; 32]>>::new();
    for offer in &manifest.offers {
        let ManifestOffer::Tally(offer) = offer else {
            panic!("Tally offer required")
        };
        expected
            .entry(offer.header.owner)
            .or_default()
            .insert(offer.header.id().unwrap());
    }
    let relevant = expected
        .values()
        .flat_map(|ids| ids.iter().copied())
        .collect::<BTreeSet<_>>();
    let query = |policy: &crate::motion::tally_policy::Policy, owner, relevant: &BTreeSet<_>| {
        tally_session_evidence::referenced_headers_for_test(&member.ledger, policy, owner, relevant)
    };
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let journal = member.ledger.fixed_test_journal();
    let journal_before = journal.journal_bytes();
    let history_before = f.history.lock().unwrap().events.clone();
    for (&owner, ids) in &expected {
        assert_eq!(query(&policy, owner, &relevant).unwrap(), *ids);
    }
    let before = admission::test_session_manifest_decodes();
    for (&owner, ids) in &expected {
        assert_eq!(query(&policy, owner, &relevant).unwrap(), *ids);
        let singleton = [*ids.first().unwrap()].into_iter().collect();
        assert_eq!(query(&policy, owner, &singleton).unwrap(), singleton);
        assert!(query(&policy, owner, &BTreeSet::new()).unwrap().is_empty());
    }
    assert!(query(&policy, 0, &relevant).unwrap().is_empty());
    let mut other_policy = policy.clone();
    other_policy.timeout_ms += 1;
    assert_ne!(policy.id().unwrap(), other_policy.id().unwrap());
    assert!(query(&other_policy, 2, &relevant).unwrap().is_empty());
    let after = admission::test_session_manifest_decodes();
    let ticket = journal.admission.fixed_by_proposer[&(f.txid.to_byte_array(), 0)];
    let reference = &journal.admission.entries[&ticket].prepared.bundle;
    let path = f.layouts[1]
        .signing
        .join("objects")
        .join(crate::socket::event::lower_hex(&reference.digest));
    let original = std::fs::read(&path).unwrap();
    let mut corrupt = original.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    std::fs::write(&path, corrupt).unwrap();
    let result = query(&policy, 2, &relevant);
    std::fs::write(&path, original).unwrap();
    assert!(
        result.is_err(),
        "cached headers cannot cover changed protected bytes"
    );
    let missing = path.with_extension("reference-test-missing");
    assert!(!missing.exists());
    std::fs::rename(&path, &missing).unwrap();
    let result = query(&policy, 2, &relevant);
    std::fs::rename(&missing, &path).unwrap();
    assert!(
        result.is_err(),
        "warm references must read their current original"
    );
    assert_eq!(query(&policy, 2, &relevant).unwrap(), expected[&2]);
    tally_session_evidence::check_reference_cache_binding(&member.ledger, f.txid);
    assert_eq!(
        member.ledger.fixed_test_journal().journal_bytes(),
        journal_before
    );
    assert_eq!(f.history.lock().unwrap().events, history_before);
    assert!(member
        .ledger
        .exact_authorization(&f.txid)
        .unwrap()
        .is_none());
    assert!(capture.entries().is_empty());
    drop(f.members);
    for layout in f.layouts {
        std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
    }
    assert_eq!(
        after, before,
        "warm reference reads must not decode nonce offers again"
    );
}

#[test]
fn tally_session_reference_guards_musig2() {
    session_reference_guards(true);
}

#[test]
fn tally_session_reference_guards_frost() {
    session_reference_guards(false);
}

fn heterogeneous(musig: bool) -> ApprovalFixture {
    let (mut members, layouts, wallet, psbt) = if musig {
        setup_profile(3, 3, true)
    } else {
        setup_threshold(3)
    };
    let history = Arc::new(Mutex::new(History::default()));
    attach(&mut members, &history);
    let mut now = NOW;
    // Carol first publishes a real window for Alice at an earlier height. All
    // later creation happens at 150, including Bob's own local supply. No
    // manifest, signature, journal record or received header is edited.
    let mut early = None;
    for _ in 0..120 {
        now += 1;
        let member = &mut members[2];
        drain_storage(member).unwrap();
        history.lock().unwrap().time.store(now, Ordering::Relaxed);
        sample(member, 149);
        member.drive_test_complete(&wallet, &At, now).unwrap();
        drain_storage(member).unwrap();
        early = member
            .ledger
            .tally_supply()
            .unwrap()
            .windows
            .values()
            .filter(|w| !w.retired && w.activated.is_some())
            .map(|w| w.decoded().unwrap().header)
            .find(|h| h.proposer == 0 && h.created_height == 149);
        if early.is_some() {
            break;
        }
    }
    let early = early.expect("Carol's original window must be activated");
    let policy = members[0].ledger.tally_policy().unwrap().unwrap();
    let mut supplied = false;
    for _ in 0..160 {
        now += 1;
        for member in &mut members {
            tick(member, &wallet, &history, None, now);
        }
        let m = &members[0];
        let candidates = m
            .ledger
            .tally_peer_candidates(
                &policy,
                &m.stream,
                0,
                m.tally.as_ref().unwrap().view.as_ref().unwrap(),
            )
            .unwrap();
        supplied = candidates
            .iter()
            .map(|(owner, _, _)| *owner)
            .collect::<BTreeSet<_>>()
            .len()
            == members.len() - 1;
        if supplied {
            break;
        }
    }
    assert!(
        supplied,
        "all original owners must be available before preparation"
    );
    let review = members[0]
        .review_payment_at(
            &wallet,
            &psbt.serialize(),
            "different creation heights",
            now,
        )
        .unwrap();
    let txid = review.txid();
    approve_ready_draft(&mut members[0], &wallet, &history, &review, &mut now);
    for _ in 0..100 {
        now += 1;
        tick(&mut members[0], &wallet, &history, Some(txid), now);
        if proposer_delivered(&members[0], &txid) {
            break;
        }
    }
    assert!(proposer_delivered(&members[0], &txid));
    // Alice and all other members stay offline during Bob's receipt and read.
    for _ in 0..100 {
        now += 1;
        tick(&mut members[1], &wallet, &history, Some(txid), now);
        if members[1].ledger.motion(&txid).unwrap().is_some() {
            break;
        }
    }
    let checked = members[1]
        .fixed_held_session(&wallet, &txid)
        .unwrap()
        .unwrap();
    assert!(
        checked
            .manifest()
            .offers
            .iter()
            .any(|o| matches!(o, ManifestOffer::Tally(o) if o.header == early)),
        "the received immutable proposal must name Carol's earlier window"
    );
    ApprovalFixture {
        members,
        layouts,
        wallet,
        history,
        txid,
        now,
    }
}

fn admitted_heights(musig: bool) {
    let mut f = heterogeneous(musig);
    let checked = f.members[1]
        .fixed_held_session(&f.wallet, &f.txid)
        .unwrap()
        .unwrap();
    let required = checked
        .manifest()
        .offers
        .iter()
        .filter_map(|o| match o {
            ManifestOffer::Tally(o) => Some(o.header.created_height),
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(required, BTreeSet::from([149, 150]));
    let member = &mut f.members[1];
    let policy = member.ledger.tally_policy().unwrap().unwrap();
    let mut supply_only = member.ledger.tally_own_creation_heights().unwrap();
    supply_only.extend(
        member
            .ledger
            .tally_peer_creation_heights(&policy, &member.stream, member.identity.my_slot)
            .unwrap(),
    );
    assert!(
        !supply_only.contains(&149),
        "fixture must isolate the admitted-session height"
    );
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let journal = member.ledger.fixed_test_journal().journal_bytes();
    let history = f.history.lock().unwrap().events.clone();
    let requested = member.tally_chain_heights().unwrap().unwrap();
    sample(member, 150);
    assert_eq!(member.ledger.fixed_test_journal().journal_bytes(), journal);
    assert_eq!(f.history.lock().unwrap().events, history);
    assert!(capture.entries().is_empty());
    eprintln!("admitted creation heights: musig={musig} supply_only={supply_only:?} required={required:?} requested={requested:?}");
    for offer in &checked.manifest().offers {
        if let ManifestOffer::Tally(offer) = offer {
            assert_eq!(
                member
                    .tally
                    .as_ref()
                    .unwrap()
                    .view
                    .as_ref()
                    .unwrap()
                    .private_eligible(&offer.header, &policy),
                Ok(()),
                "fresh acquisition must cover every original admitted header"
            );
        }
    }
    assert!(required.is_subset(&requested.into_iter().collect()));
    // The original proposal and public signature remain unchanged. Supplying
    // the missing block is observation only, never consent or private entry.
    let same = member
        .fixed_held_session(&f.wallet, &f.txid)
        .unwrap()
        .unwrap();
    assert_eq!(same.id(), checked.id());
    assert!(member
        .ledger
        .exact_authorization(&f.txid)
        .unwrap()
        .is_none());
    assert!(capture.entries().is_empty());
    drop(f.members);
    for layout in f.layouts {
        std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
    }
}

#[test]
fn tally_admitted_session_creation_heights_musig2() {
    admitted_heights(true);
}
#[test]
fn tally_admitted_session_creation_heights_frost() {
    admitted_heights(false);
}

fn payment_finishes(musig: bool) {
    let mut f = heterogeneous(musig);
    let original = f.members[1]
        .fixed_held_session(&f.wallet, &f.txid)
        .unwrap()
        .unwrap();
    let reference_policy = f.members[1].ledger.tally_policy().unwrap().unwrap();
    let reference_ids = original
        .manifest()
        .offers
        .iter()
        .filter_map(|offer| match offer {
            ManifestOffer::Tally(offer) if offer.header.owner == 2 => {
                Some(offer.header.id().unwrap())
            }
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    assert!(!reference_ids.is_empty());
    assert_eq!(
        crate::store::orderings::tally_session_evidence::referenced_headers_for_test(
            &f.members[1].ledger,
            &reference_policy,
            2,
            &reference_ids,
        )
        .unwrap(),
        reference_ids,
    );
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    for seat in [1usize, 2] {
        for _ in 0..100 {
            f.now += 1;
            tick(
                &mut f.members[seat],
                &f.wallet,
                &f.history,
                Some(f.txid),
                f.now,
            );
            if f.members[seat].ledger.motion(&f.txid).unwrap().is_some() {
                break;
            }
        }
        let review = f.members[seat].review_motion(&f.wallet, &f.txid).unwrap();
        f.members[seat]
            .commit_approval(&f.wallet, &Chain, &review, f.now)
            .unwrap();
        for _ in 0..120 {
            f.now += 1;
            let m = &mut f.members[seat];
            tick(m, &f.wallet, &f.history, Some(f.txid), f.now);
            let complete = m
                .ledger
                .fixed_payment(&f.txid)
                .unwrap()
                .is_some_and(|p| p.completion.is_some());
            let released = m
                .ledger
                .fixed_test_journal()
                .fixed_acts
                .acts
                .values()
                .any(|a| a.plan.author == seat as u8 && a.released.is_some());
            if (complete || released)
                && m.ledger
                    .owed()
                    .unwrap()
                    .iter()
                    .all(|row| row.txid != Some(f.txid))
            {
                break;
            }
        }
        let entries = capture.entries();
        let expected: usize = original
            .manifest()
            .groups
            .iter()
            .filter(|g| g.mask & (1 << seat) != 0)
            .map(|g| g.inputs.len())
            .sum();
        assert_eq!(
            entries
                .iter()
                .filter(|(author, _)| *author == seat as u8)
                .count(),
            expected,
            "sign the complete original vector exactly once"
        );
        assert_eq!(
            f.members[seat]
                .fixed_held_session(&f.wallet, &f.txid)
                .unwrap()
                .unwrap()
                .id(),
            original.id()
        );
        assert!(
            f.members[seat]
                .ledger
                .owed()
                .unwrap()
                .iter()
                .all(|row| row.txid != Some(f.txid)),
            "original handoff must finish"
        );
    }
    let last = &f.members[2];
    assert!(last
        .ledger
        .fixed_payment(&f.txid)
        .unwrap()
        .unwrap()
        .completion
        .is_some());
    let stored = last.ledger.motion(&f.txid).unwrap().unwrap();
    let context = last.fixed_context(&f.wallet, &stored.psbt, 0).unwrap();
    context
        .verify_completion(&Psbt::deserialize(&stored.psbt).unwrap())
        .unwrap();
    assert_original_group_verified(last, &f.wallet, &f.txid, original.id(), 7);
    let entries = capture.entries();
    assert_eq!(
        entries.iter().copied().collect::<BTreeSet<_>>().len(),
        entries.len()
    );
    // A completed original must not pin its historic heights forever. Bob's
    // own supply and ordinary proposer inventory still need only height 150.
    for _ in 0..100 {
        f.now += 1;
        tick(
            &mut f.members[1],
            &f.wallet,
            &f.history,
            Some(f.txid),
            f.now,
        );
        if f.members[1]
            .ledger
            .fixed_payment(&f.txid)
            .unwrap()
            .is_some_and(|p| p.completion.is_some())
        {
            break;
        }
    }
    assert!(f.members[1]
        .ledger
        .fixed_payment(&f.txid)
        .unwrap()
        .unwrap()
        .completion
        .is_some());
    assert!(!f.members[1]
        .tally_chain_heights()
        .unwrap()
        .unwrap()
        .contains(&149));
    assert!(
        crate::store::orderings::tally_session_evidence::referenced_headers_for_test(
            &f.members[1].ledger,
            &reference_policy,
            2,
            &reference_ids,
        )
        .unwrap()
        .is_empty(),
        "completed work cannot remain a retention reference through a warm cache"
    );
    assert_eq!(
        capture.entries(),
        entries,
        "public completion cannot enter private work"
    );
    drop(f.members);
    for layout in f.layouts {
        std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
    }
}

#[test]
fn tally_admitted_session_heights_complete_original_musig2() {
    payment_finishes(true);
}
#[test]
fn tally_admitted_session_heights_complete_original_frost() {
    payment_finishes(false);
}

#[test]
fn tally_admitted_session_heights_read_current_original_and_preserve_budget() {
    for musig in [false, true] {
        let mut f = heterogeneous(musig);
        let member = &mut f.members[1];
        let policy = member.ledger.tally_policy().unwrap().unwrap();
        assert!(member
            .tally_chain_heights()
            .unwrap()
            .unwrap()
            .contains(&149));
        crate::store::orderings::tally_session_evidence::check_height_cache_binding(
            &member.ledger,
            &policy,
            f.txid,
        );
        crate::store::orderings::tally_session_evidence::check_height_cache_holds_scanned_set(
            &member.ledger,
            &policy,
            f.txid,
        );
        // Reusing the same authenticated file under a different policy cannot
        // carry creation heights from the original policy into that request.
        let mut other = policy.clone();
        other.timeout_ms += 1;
        assert_ne!(policy.id().unwrap(), other.id().unwrap());
        let mut other_heights = std::collections::BTreeSet::new();
        member
            .ledger
            .tally_extend_session_creation_heights(&other, &mut other_heights)
            .unwrap();
        assert!(other_heights.is_empty());
        let mut original_heights = std::collections::BTreeSet::new();
        member
            .ledger
            .tally_extend_session_creation_heights(&policy, &mut original_heights)
            .unwrap();
        assert!(original_heights.contains(&149));
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let journal = member.ledger.fixed_test_journal();
        let ticket = journal.admission.fixed_by_proposer[&(f.txid.to_byte_array(), 0)];
        let reference = &journal.admission.entries[&ticket].prepared.bundle;
        let path = f.layouts[1]
            .signing
            .join("objects")
            .join(crate::socket::event::lower_hex(&reference.digest));
        let original = std::fs::read(&path).unwrap();
        let mut corrupted = original.clone();
        *corrupted.last_mut().unwrap() ^= 1;
        std::fs::write(&path, corrupted).unwrap();
        let corrupt_result = member.tally_chain_heights();
        std::fs::write(&path, original).unwrap();
        assert!(
            corrupt_result.is_err(),
            "a cached height cannot cover a changed original"
        );
        let missing = path.with_extension("height-test-missing");
        assert!(!missing.exists());
        std::fs::rename(&path, &missing).unwrap();
        let missing_result = member.tally_chain_heights();
        std::fs::rename(&missing, &path).unwrap();
        assert!(
            missing_result.is_err(),
            "warm height collection must read its current original"
        );
        assert!(member
            .tally_chain_heights()
            .unwrap()
            .unwrap()
            .contains(&149));
        let before = journal.journal_bytes();
        let history = f.history.lock().unwrap().events.clone();
        let mut full = (1_000..1_000 + tally_chain::MAX_CREATIONS as u32).collect::<BTreeSet<_>>();
        assert!(
            matches!(
                member
                    .ledger
                    .tally_extend_session_creation_heights(&policy, &mut full),
                Err(LedgerError::Capacity)
            ),
            "never silently omit a required height when the budget is full"
        );
        assert_eq!(member.ledger.fixed_test_journal().journal_bytes(), before);
        assert_eq!(f.history.lock().unwrap().events, history);
        assert!(member
            .ledger
            .exact_authorization(&f.txid)
            .unwrap()
            .is_none());
        assert!(capture.entries().is_empty());
        drop(f.members);
        for layout in f.layouts {
            std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
        }
    }
}
