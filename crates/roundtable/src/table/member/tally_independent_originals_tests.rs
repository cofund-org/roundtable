//! Two proposers independently bind the same reviewed transaction. Losing an
//! exact local window fences its root; every other root needs its own proof.
use super::*;

#[test]
fn independent_original_roots_musig2() {
    schedule(true, Loss::RetiredWindow);
}

#[test]
fn independent_original_roots_frost() {
    schedule(false, Loss::RetiredWindow);
}

#[test]
fn interrupted_original_with_independent_musig2() {
    schedule(true, Loss::LostContinuation);
}

#[test]
fn interrupted_original_with_independent_frost() {
    schedule(false, Loss::LostContinuation);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Loss {
    RetiredWindow,
    LostContinuation,
}

fn schedule(musig: bool, loss: Loss) {
    use crate::motion::tally_readiness::State;
    let (mut members, layouts, wallet, psbt) =
        setup_profile(if musig { 4 } else { 3 }, if musig { 4 } else { 5 }, musig);
    let history = Arc::new(Mutex::new(History::default()));
    attach(&mut members, &history);
    let mut now = NOW;
    let proposers = [0usize, 2];
    let suppliers = if musig { 4 } else { 3 };
    // Both devices pre-process before either publishes its payment.
    for _ in 0..180 {
        now += 1;
        for m in members.iter_mut().take(suppliers) {
            tick(m, &wallet, &history, None, now);
        }
        if proposers.iter().all(|&p| {
            let candidates = fixture_peer_candidates(&mut members[p]).unwrap();
            (0..suppliers as u8)
                .filter(|&s| usize::from(s) != p)
                .all(|s| {
                    candidates
                        .iter()
                        .any(|(owner, _, available)| *owner == s && *available != 0)
                })
        }) {
            break;
        }
    }
    let reviews = proposers.map(|p| {
        members[p]
            .review_payment_at(
                &wallet,
                &psbt.serialize(),
                "same payment on independent visits",
                now,
            )
            .unwrap()
    });
    let txid = reviews[0].txid();
    assert_eq!(reviews[1].txid(), txid);
    for _ in 0..100 {
        now += 1;
        for &p in &proposers {
            tick(&mut members[p], &wallet, &history, Some(txid), now);
        }
        if proposers.iter().all(|&p| {
            sample(&mut members[p], 150);
            members[p].tally_proposal_readiness(&wallet, &txid).unwrap()
                == Some(crate::table::member::TallyProposalReadiness::Ready)
        }) {
            break;
        }
    }
    for (&p, review) in proposers.iter().zip(&reviews) {
        // This wallet takes its own chain reading on the foreground visit.
        // The other proposer's approval may have outlasted its earlier sample.
        sample(&mut members[p], 150);
        assert_eq!(
            members[p].tally_proposal_readiness(&wallet, &txid).unwrap(),
            Some(crate::table::member::TallyProposalReadiness::Ready)
        );
        approve_ready_draft(&mut members[p], &wallet, &history, review, &mut now);
    }
    for _ in 0..160 {
        now += 1;
        for &p in &proposers {
            tick(&mut members[p], &wallet, &history, Some(txid), now);
        }
        if proposers
            .iter()
            .all(|&p| proposer_delivered(&members[p], &txid))
        {
            break;
        }
    }
    assert!(proposers
        .iter()
        .all(|&p| proposer_delivered(&members[p], &txid)));
    let mut f = ApprovalFixture {
        members,
        layouts,
        wallet,
        history,
        now,
        txid,
    };
    for _ in 0..160 {
        f.now += 1;
        tick(&mut f.members[1], &f.wallet, &f.history, Some(txid), f.now);
        if f.members[1]
            .fixed_held_sessions(&f.wallet, &txid)
            .unwrap()
            .len()
            == 2
        {
            break;
        }
    }
    let sessions = f.members[1].fixed_held_sessions(&f.wallet, &txid).unwrap();
    assert_eq!(sessions.len(), 2);
    let [old, good] = proposers.map(|p| {
        sessions
            .iter()
            .find(|s| usize::from(s.manifest().proposal.proposer) == p)
            .unwrap()
    });
    let reread = f.members[1].fixed_held_sessions(&f.wallet, &txid).unwrap();
    assert!(
        sessions
            .iter()
            .zip(&reread)
            .all(|(previous, current)| Arc::ptr_eq(previous, current)),
        "alternating proposers must retain both public proofs"
    );
    let header = |checked: &crate::motion::signing_context::Checked| {
        checked
            .manifest()
            .offers
            .iter()
            .find_map(|o| match o {
                crate::motion::sign_protocol::ManifestOffer::Tally(t) if t.header.owner == 1 => {
                    Some(t.header.id().unwrap())
                }
                _ => None,
            })
            .unwrap()
    };
    let original_roots = [old.id(), good.id()];
    let old_header = header(old);
    let good_header = header(good);
    assert_ne!(old.id(), good.id());
    assert_ne!(old_header, good_header);
    let m = &mut f.members[1];
    let supply = m.ledger.tally_supply().unwrap();
    let (spare_id, spare) = supply
        .windows
        .into_iter()
        .find(|(_, w)| {
            w.activated.is_some() && !w.retired && w.decoded().unwrap().header.proposer == 3
        })
        .expect("unrelated active supply for proposer 3");
    let spare_allocation = m.ledger.nonce_windows().unwrap().windows[&spare.allocation].clone();
    assert_eq!(spare_allocation.used(), 0);
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let act_id = |c: &crate::motion::signing_context::Checked| {
        c.plan(1, &[if musig { 15 } else { 7 }])
            .unwrap()
            .id()
            .unwrap()
    };
    let old_act = act_id(old);
    let good_act = act_id(good);
    match loss {
        Loss::RetiredWindow => {
            let marker = crate::table::nonce_marker::installed().unwrap();
            crate::table::tally_supply::Owner::new(&mut OsEntropy)
                .unwrap()
                .retire(&mut m.ledger, marker.as_ref(), old_header)
                .unwrap();
            sample(m, 150);
            assert_eq!(
                m.tally_session_assessment(old).unwrap().state,
                State::Blocked
            );
        }
        Loss::LostContinuation => {
            let review = m.review_motion(&f.wallet, &txid).unwrap();
            m.ledger.musig2_chain_checked(txid, true);
            sample(m, 150);
            m.commit_approval(&f.wallet, &Chain, &review, f.now)
                .unwrap();
            drain_storage(m).unwrap();
            // Advance the original retained action only to its confirmed
            // private state, then persist Entering before losing the owner.
            for _ in 0..100 {
                f.now += 1;
                f.history
                    .lock()
                    .unwrap()
                    .time
                    .store(f.now, Ordering::Relaxed);
                sample(m, 150);
                m.ledger.musig2_chain_checked(txid, true);
                m.fixed_commit_approval(&f.wallet, &review, old, f.now)
                    .unwrap();
                drain_storage(m).unwrap();
                if m.tally_test_private_ready() {
                    break;
                }
            }
            assert!(m.tally_test_private_ready());
            assert!(capture.entries().is_empty());
            let (lane, observed, release) =
                crate::store::orderings::journal_worker::Reservation::gated();
            m.tally_test_begin_entry(old, lane);
            observed.recv_timeout(Duration::from_secs(2)).unwrap();
            release.send(()).unwrap();
            drain_storage(m).unwrap();
            let act = m.ledger.fixed_act(old_act).unwrap();
            let private = act.tally.unwrap();
            assert!(act.result.is_none() && private.confirmed.is_some());
            assert_eq!(private.entered, 1);
            assert!(private.saved.is_empty() && capture.entries().is_empty());
        }
    }
    assert!(m.tally_session_assessment(good).unwrap().useful_for(1));
    drop(sessions);
    reopen_late_signature_receiver(&mut f);
    let m = &mut f.members[1];
    let reopened = m.fixed_held_sessions(&f.wallet, &txid).unwrap();
    assert_eq!(reopened.len(), 2);
    let [old, good] = proposers.map(|p| {
        reopened
            .iter()
            .find(|s| usize::from(s.manifest().proposal.proposer) == p)
            .unwrap()
    });
    assert_eq!([old.id(), good.id()], original_roots);
    assert_eq!(header(old), old_header);
    assert_eq!(header(good), good_header);
    assert_eq!(
        m.tally_session_assessment(old).unwrap().state,
        State::Blocked
    );
    assert!(m.tally_session_assessment(good).unwrap().useful_for(1));
    let supply = m.ledger.tally_supply().unwrap();
    assert!(!supply.windows[&good_header].retired);
    match loss {
        Loss::RetiredWindow => assert!(supply.windows[&old_header].retired),
        Loss::LostContinuation => {
            assert!(!supply.windows[&old_header].retired);
            let assessment = m.tally_session_assessment(old).unwrap();
            assert!(assessment.authors.iter().any(|a| a.owner == 1
                && a.reasons
                    .contains(&crate::motion::tally_readiness::Reason::ContinuityLost)));
            let act = m.ledger.fixed_act(old_act).unwrap();
            let private = act.tally.unwrap();
            assert!(act.result.is_none() && private.saved.is_empty());
            assert_eq!(private.entered, 1);
        }
    }
    assert_eq!(supply.windows[&spare_id], spare);
    assert_eq!(
        m.ledger.nonce_windows().unwrap().windows[&spare.allocation],
        spare_allocation
    );
    let status = m.tally_payment_status(&f.wallet, &txid).unwrap().unwrap();
    assert_eq!(status.sessions.len(), 2);
    assert_eq!(status.approved, loss == Loss::LostContinuation);
    assert!(capture.entries().is_empty());
    let review = m.review_motion(&f.wallet, &txid).unwrap();
    m.ledger.musig2_chain_checked(txid, true);
    sample(m, 150);
    if loss == Loss::RetiredWindow {
        m.commit_approval(&f.wallet, &Chain, &review, f.now)
            .unwrap();
    } else {
        assert!(m.approval_saved_for_review(&review).unwrap());
    }
    drain_storage(m).unwrap();
    for _ in 0..180 {
        f.now += 1;
        tick(m, &f.wallet, &f.history, Some(txid), f.now);
        if m.ledger
            .fixed_act_lookup(good_act)
            .unwrap()
            .is_some_and(|a| a.released.is_some())
        {
            break;
        }
    }
    assert!(m.approval_saved_for_review(&review).unwrap());
    assert!(m
        .ledger
        .fixed_act_lookup(old_act)
        .unwrap()
        .is_none_or(|a| a.result.is_none()));
    assert!(m.ledger.fixed_act(good_act).unwrap().released.is_some());
    let receiver_nonce = |root: &crate::motion::signing_context::Checked| {
        let mut matches = Vec::new();
        for group in &root.manifest().groups {
            for input in &group.inputs {
                for r in &input.others {
                    let crate::motion::sign_protocol::ManifestOffer::Tally(offer) =
                        &root.manifest().offers[usize::from(r.offer)]
                    else {
                        panic!("Tally offer required");
                    };
                    if offer.header.owner == 1 {
                        matches.push(offer.pairs[usize::from(r.index)]);
                    }
                }
            }
        }
        assert_eq!(matches.len(), 1);
        matches[0]
    };
    let forbidden = receiver_nonce(old);
    let mut expected = std::collections::BTreeSet::from([receiver_nonce(good)]);
    // The one exact payment approval can also authorize the receiver's own
    // independently bound proposer slot. Attribute every such backend entry
    // to a held public component; no additional or repeated nonce is allowed.
    let held = m.fixed_held_sessions(&f.wallet, &txid).unwrap();
    for root in held.iter().filter(|s| s.manifest().proposal.proposer == 1) {
        assert!(m
            .ledger
            .fixed_proposer_for_payment(&txid, 1)
            .unwrap()
            .is_some_and(|p| p.released.is_some() && p.manifest_id == Some(root.id())));
        for group in &root.manifest().groups {
            for input in &group.inputs {
                assert!(expected.insert(input.proposer_nonce));
            }
        }
    }
    let entries = capture.entries();
    assert!(entries.iter().all(|(author, _)| *author == 1));
    let actual = entries
        .iter()
        .map(|(_, nonce)| *nonce)
        .collect::<std::collections::BTreeSet<_>>();
    assert!(!actual.contains(&forbidden));
    assert_eq!(actual.len(), entries.len(), "a private nonce entered twice");
    assert_eq!(
        actual, expected,
        "every entry must match an independently verified route"
    );

    assert_eq!(
        m.ledger.nonce_windows().unwrap().windows[&spare.allocation].used(),
        0
    );
    eprintln!("Independent original roots: musig={musig} roots=2 loss={loss:?} old_blocked=true good_released=true approvals=1 private_entries={} spare_used=0 reopened=true", entries.len());
    drop(f.members);
    for layout in f.layouts {
        std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
    }
}
