//! A late public contribution restores the original durable consent, not a new
//! approval or payment. Retirement is installed at a quiescent consent boundary;
//! this does not claim the separate native controller/UI arrival schedule.
use super::*;
use crate::motion::{sign_protocol::Approval, tally_readiness::State};

#[test]
fn tally_late_signature_keeps_original_authorization_musig2() {
    original_authorization(true, false, true);
}

#[test]
fn tally_late_signature_keeps_original_authorization_frost() {
    original_authorization(false, false, true);
}

#[test]
fn tally_late_signature_keeps_original_authorization_after_reopen_musig2() {
    original_authorization(true, true, true);
}

#[test]
fn tally_late_signature_keeps_original_authorization_after_reopen_frost() {
    original_authorization(false, true, true);
}

#[test]
fn tally_missing_signature_keeps_original_authorization_blocked_musig2() {
    original_authorization(true, false, false);
}

#[test]
fn tally_missing_signature_keeps_original_authorization_blocked_frost() {
    original_authorization(false, false, false);
}

fn original_authorization(musig: bool, reopen: bool, deliver: bool) {
    let mut f = if musig {
        approval_fixture_from_setup(setup_profile(3, 3, true), None)
    } else {
        approval_fixture()
    };
    let checked = f.members[1]
        .fixed_held_session(&f.wallet, &f.txid)
        .unwrap()
        .unwrap();
    let manifest = checked.manifest().encode().unwrap();
    let alice_groups = checked
        .manifest()
        .groups
        .iter()
        .filter(|g| g.mask & 4 != 0)
        .map(|g| g.mask)
        .collect::<Vec<_>>();
    let alice_id = checked.plan(2, &alice_groups).unwrap().id().unwrap();

    // Alice produces and publishes her original vector on her own visit.
    // Bob has not seen that vector and never runs while Alice is signing.
    for _ in 0..80 {
        f.now += 1;
        tick(
            &mut f.members[2],
            &f.wallet,
            &f.history,
            Some(f.txid),
            f.now,
        );
        if f.members[2].ledger.motion(&f.txid).unwrap().is_some() {
            break;
        }
    }
    let alice_review = f.members[2].review_motion(&f.wallet, &f.txid).unwrap();
    f.members[2]
        .commit_approval(&f.wallet, &Chain, &alice_review, f.now)
        .unwrap();
    for _ in 0..150 {
        f.now += 1;
        tick(
            &mut f.members[2],
            &f.wallet,
            &f.history,
            Some(f.txid),
            f.now,
        );
        if f.members[2]
            .ledger
            .fixed_act_lookup(alice_id)
            .unwrap()
            .is_some_and(|a| a.released.is_some())
            && f.members[2]
                .ledger
                .owed()
                .unwrap()
                .iter()
                .all(|r| r.txid != Some(f.txid))
        {
            break;
        }
    }
    assert!(f.members[2]
        .ledger
        .fixed_act(alice_id)
        .unwrap()
        .released
        .is_some());
    assert!(f.members[2]
        .ledger
        .owed()
        .unwrap()
        .iter()
        .all(|r| r.txid != Some(f.txid)));

    let delayed = f
        .history
        .lock()
        .unwrap()
        .events
        .iter()
        .filter_map(|(id, event)| {
            let opened = crate::envelope::open::open_wrap(
                &f.members[1].stream,
                &f.members[1].identity.wallet_id,
                event["content"].as_str()?,
            )
            .ok()?;
            if opened.author != f.members[2].seal.public() {
                return None;
            }
            let Payload::FixedSigning {
                unsigned_txid,
                body,
                ..
            } = opened.payload
            else {
                return None;
            };
            let approval = Approval::decode(&body).ok()?;
            (unsigned_txid == f.txid && approval.author == 2 && approval.manifest == checked.id())
                .then(|| id.clone())
        })
        .collect::<BTreeSet<_>>();
    assert!(
        !delayed.is_empty(),
        "delay the actual already-published approval"
    );
    let original_seals = {
        let history = f.history.lock().unwrap();
        delayed
            .iter()
            .map(|id| {
                crate::envelope::open::open_wrap(
                    &f.members[1].stream,
                    &f.members[1].identity.wallet_id,
                    history.events[id]["content"].as_str().unwrap(),
                )
                .unwrap()
                .seal_json
            })
            .collect::<BTreeSet<_>>()
    };
    assert!(!original_seals.is_empty());
    f.history
        .lock()
        .unwrap()
        .hidden
        .extend(delayed.iter().cloned());

    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let review = f.members[1].review_motion(&f.wallet, &f.txid).unwrap();
    // This is the only approval command Bob issues in this schedule.
    f.members[1]
        .commit_approval(&f.wallet, &Chain, &review, f.now)
        .unwrap();
    drain_storage(&mut f.members[1]).unwrap();
    assert_eq!(
        f.members[1].tally_test_approval_ready().unwrap().0,
        crate::store::orderings::ApprovalPhase::Consent
    );
    assert!(f.members[1].tally_storage_completion_ready().is_none());
    assert!(capture.entries().is_empty());
    let authorization = f.members[1]
        .ledger
        .exact_authorization(&f.txid)
        .unwrap()
        .unwrap();
    assert!(!authorization.recovered);
    let episode = f.members[1]
        .ledger
        .signing_delivery_episode(&f.txid)
        .unwrap()
        .unwrap();

    // No private/read continuation is live at this completed consent boundary.
    // The existing helper authenticates both actual retirement originals through
    // table intake. It does not delete a source underneath an owned read.
    readiness_retire_peer(&mut f, 2);
    if !musig {
        // Retire the unsigned alternative routes too. Alice's late original
        // will then restore the unchanged group containing proposer/Bob/Alice.
        readiness_retire_peer(&mut f, 3);
        readiness_retire_peer(&mut f, 4);
    }
    let alice_journal = f.members[2].ledger.fixed_test_journal().journal_bytes();
    assert_eq!(
        f.members[1]
            .tally_session_assessment(&checked)
            .unwrap()
            .state,
        State::Blocked
    );
    let blocked = f.members[1]
        .tally_payment_status(&f.wallet, &f.txid)
        .unwrap()
        .unwrap();
    assert_eq!(blocked.work, crate::table::member::TallyWorkState::Blocked);
    assert!(blocked.approved && !blocked.can_approve && !blocked.signature_saved);
    assert_eq!(blocked.signatures, 1);
    assert_eq!(
        f.members[1].fixed_commit_approval(&f.wallet, &review, &checked, f.now),
        Err(SpendError::SigningRouteBlocked)
    );
    assert_eq!(
        f.members[1]
            .ledger
            .exact_authorization(&f.txid)
            .unwrap()
            .as_ref(),
        Some(&authorization)
    );
    assert!(capture.entries().is_empty());

    if reopen {
        // A real close drops the completed volatile preparation before opening
        // a new ledger owner; there is no pending write or entered private job.
        f.members[1].tally = None;
        reopen_late_signature_receiver(&mut f);
        assert_eq!(
            f.members[1]
                .ledger
                .exact_authorization(&f.txid)
                .unwrap()
                .as_ref(),
            Some(&authorization)
        );
        assert_eq!(
            f.members[1]
                .tally_session_assessment(&checked)
                .unwrap()
                .state,
            State::Blocked
        );
    }
    // Exercise ordinary Member turns while the signature is still delayed.
    // Retirement cannot manufacture a signature or discard the original consent.
    for _ in 0..8 {
        f.now += 1;
        tick(
            &mut f.members[1],
            &f.wallet,
            &f.history,
            Some(f.txid),
            f.now,
        );
        assert!(capture.entries().is_empty());
        assert_eq!(
            f.members[1]
                .ledger
                .exact_authorization(&f.txid)
                .unwrap()
                .as_ref(),
            Some(&authorization)
        );
    }
    if !deliver {
        // Hidden history is not a delivered contribution. Preserve the
        // original consent, but never infer Alice's signature or enter Bob.
        let still_blocked = f.members[1].tally_session_assessment(&checked).unwrap();
        assert_eq!(still_blocked.state, State::Blocked);
        assert_eq!(still_blocked.signatures(), 1);
        assert!(capture.entries().is_empty());
        let current_episode = f.members[1]
            .ledger
            .signing_delivery_episode(&f.txid)
            .unwrap()
            .unwrap();
        assert_eq!(
            (
                current_episode.generation,
                current_episode.started,
                current_episode.expires
            ),
            (episode.generation, episode.started, episode.expires),
        );
        assert_eq!(
            f.members[1]
                .fixed_held_session(&f.wallet, &f.txid)
                .unwrap()
                .unwrap()
                .manifest()
                .encode()
                .unwrap(),
            manifest,
        );
        drop(f.members);
        for layout in f.layouts {
            std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
        }
        return;
    }
    f.history
        .lock()
        .unwrap()
        .hidden
        .retain(|id| !delayed.contains(id));
    // Merely unhiding old history does not deliver a message to a newer live
    // subscription. A member may rewrap Alice's unchanged authenticated seal;
    // this supplies actual late relay delivery without another Alice signature,
    // another Bob approval, or any change to the immutable signing manifest.
    for seal in &original_seals {
        let receiver = &f.members[1];
        let wrap = crate::envelope::build::wrap_retained_seal(
            &receiver.stream,
            &receiver.publisher,
            &receiver.identity.wallet_id,
            seal,
            f.now,
            &mut OsEntropy,
        )
        .unwrap();
        f.history.lock().unwrap().events.insert(
            crate::socket::event::lower_hex(&wrap.id),
            serde_json::from_slice(&wrap.event).unwrap(),
        );
    }
    for _ in 0..220 {
        f.now += 1;
        tick(
            &mut f.members[1],
            &f.wallet,
            &f.history,
            Some(f.txid),
            f.now,
        );
        // Only existing, explicitly scheduled public work may verify the late
        // vector. Neither a public receipt nor this hint supplies new consent.
        if f.members[1].public_inbox_continuation_ready() {
            f.members[1]
                .continue_public_inbox_until(
                    &f.wallet,
                    f.now,
                    crate::elapsed::Deadline::after(Duration::from_secs(1)).unwrap(),
                )
                .unwrap();
            drain_storage(&mut f.members[1]).unwrap();
        }
        if f.members[1]
            .ledger
            .fixed_payment(&f.txid)
            .unwrap()
            .is_some_and(|p| p.completion.is_some())
        {
            break;
        }
    }
    assert!(
        f.members[1]
            .ledger
            .fixed_payment(&f.txid)
            .unwrap()
            .unwrap()
            .completion
            .is_some(),
        "original authorization did not complete: musig={musig} reopen={reopen} status={:?} ready={:?} assessment={:?} entries={:?}",
        f.members[1].tally_payment_status(&f.wallet, &f.txid),
        f.members[1].tally_test_approval_ready().map(|v| v.0),
        f.members[1].tally_session_assessment(&checked),
        capture.entries(),
    );
    // Only the progress latch advances: every immutable approval field,
    // including its exact review and incarnation, remains the original one.
    let mut signed_authorization = authorization.clone();
    signed_authorization.state = crate::store::latch::LatchState::Signed;
    assert_eq!(
        f.members[1]
            .ledger
            .exact_authorization(&f.txid)
            .unwrap()
            .as_ref(),
        Some(&signed_authorization)
    );
    let final_episode = f.members[1]
        .ledger
        .signing_delivery_episode(&f.txid)
        .unwrap()
        .unwrap();
    assert_eq!(
        (
            final_episode.generation,
            final_episode.started,
            final_episode.expires
        ),
        (episode.generation, episode.started, episode.expires)
    );
    assert_eq!(
        f.members[1]
            .fixed_held_session(&f.wallet, &f.txid)
            .unwrap()
            .unwrap()
            .manifest()
            .encode()
            .unwrap(),
        manifest
    );
    assert!(!capture.entries().is_empty());
    assert!(capture.entries().iter().all(|(owner, _)| *owner == 1));
    assert_eq!(
        capture.entries().iter().collect::<BTreeSet<_>>().len(),
        capture.entries().len()
    );
    assert!(
        f.members[2].ledger.fixed_test_journal().journal_bytes() == alice_journal,
        "Alice stays offline and her retired private resources never run again"
    );
    eprintln!("Original authorization after late signature: musig={musig} reopen={reopen} approval_commands=1 original_deadline=true complete=true");
    drop(f.members);
    for layout in f.layouts {
        std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
    }
}
