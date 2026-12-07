use super::*;
use crate::crypto::stream::{Plane, StreamKey};
use crate::store::orderings::Ledger;
use crate::table::{
    cut::Cut, fixed_signing, member::OsEntropy, nonce_marker::TestFileMarker, seams::StoreLayout,
};
use std::{
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
};

fn copy(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    std::fs::set_permissions(to, std::fs::metadata(from).unwrap().permissions()).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let target = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy(&e.path(), &target)
        } else {
            std::fs::copy(e.path(), target).unwrap();
        }
    }
}
fn context(scheme: Scheme) -> Rig {
    if scheme == Scheme::Frost {
        fixture(scheme, 5, 3, 0, 12)
    } else {
        fixture(scheme, 2, 2, 0, 3)
    }
}

#[test]
fn approval_recovery_rejects_wrong_owner_bad_shares_and_incomplete_group_vectors() {
    use crate::envelope::{build, payload::Payload};
    use crate::store::journal_state;
    let root = std::env::temp_dir().join(format!(
        "mdk-approval-recovery-invalid-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&root).unwrap();
    let (rig, checked, layout) =
        super::private_crash_tests::approval_recovery_fixture(Scheme::Frost, &root, true);
    let prefix = root.join("prefix");
    copy(layout.database.parent().unwrap(), &prefix);
    let mut live = Ledger::open(&layout, &mut OsEntropy).unwrap();
    let txid = checked.manifest.proposal.txid().unwrap();
    live.musig2_chain_checked(txid, true);
    let marker = TestFileMarker::new(root.join("host"));
    let groups = own_groups(&checked, 1);
    let act = fixed_signing::approve(
        &mut live,
        &marker,
        &checked,
        1,
        &groups,
        b"checked originals",
        &factory(&rig, 1),
    )
    .unwrap();
    let body = live.fixed_read(act.result.as_ref().unwrap()).unwrap();
    drop(live);
    let stream = StreamKey::derive(Plane::Table, &[45; 32], &checked.profile.wallet).unwrap();
    let mut restored =
        Ledger::open(&StoreLayout::beside(&prefix, "member"), &mut OsEntropy).unwrap();
    let before = journal_state::encode(&restored.fixed_test_journal()).unwrap();
    let mut bad = Approval::decode(&body).unwrap();
    bad.contributions[0].partials[0][0] ^= 1;
    let mut subset = Approval::decode(&body).unwrap();
    subset.contributions.pop();
    for (owner, bytes) in [
        (2, body.clone()),
        (1, bad.encode().unwrap()),
        (1, subset.encode().unwrap()),
    ] {
        let payload = Payload::FixedSigning {
            wallet_id: checked.profile.wallet,
            unsigned_txid: txid,
            body: bytes,
        };
        let seal = build::build_seal(
            &stream,
            &SealKey(rig.owners[owner]),
            &payload,
            &checked.profile.wallet,
            1000,
            &mut FixedEntropy(51),
        )
        .unwrap();
        assert!(
            fixed_signing::recover_approval(&mut restored, &checked, 1, &stream, &seal).is_err()
        );
        assert_eq!(
            journal_state::encode(&restored.fixed_test_journal()).unwrap(),
            before
        );
    }
}

#[test]
fn approval_public_recovery_child() {
    let Ok(home) = std::env::var("MDK_APPROVAL_RECOVERY_HOME") else {
        return;
    };
    let root = Path::new(&home);
    let scheme = if std::env::var("MDK_APPROVAL_RECOVERY_SCHEME").unwrap() == "frost" {
        Scheme::Frost
    } else {
        Scheme::Musig2
    };
    let rig = context(scheme);
    let checked = rig
        .context
        .check(
            Manifest::decode(&std::fs::read(root.join("manifest")).unwrap()).unwrap(),
            0,
        )
        .unwrap();
    let mut ledger = Ledger::open(&StoreLayout::beside(root, "member"), &mut OsEntropy).unwrap();
    let stream = StreamKey::derive(Plane::Table, &[45; 32], &checked.profile.wallet).unwrap();
    let original = std::fs::read(root.join("original")).unwrap();
    // No host marker and no spending key are installed in this process.
    crate::table::nonce_marker::clear_for_this_thread();
    std::env::set_var(
        Cut::VARIABLE,
        std::env::var("MDK_APPROVAL_RECOVERY_CUT").unwrap(),
    );
    if std::env::var_os("MDK_APPROVAL_RECOVERY_ASYNC").is_some() {
        let recovery =
            fixed_signing::authenticate_approval(&checked, 1, &stream, &original).unwrap();
        let mut flight = ledger
            .prepare_approval_recovery(
                &checked,
                &recovery,
                crate::store::orderings::journal_worker::Reservation::new().unwrap(),
            )
            .unwrap();
        let until = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            match flight.poll(&mut ledger) {
                std::task::Poll::Ready(result) => {
                    result.unwrap();
                    break;
                }
                std::task::Poll::Pending => {
                    assert!(std::time::Instant::now() < until);
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
            }
        }
    } else {
        fixed_signing::recover_approval(&mut ledger, &checked, 1, &stream, &original).unwrap();
    }
    panic!("approval recovery cut was not reached");
}

#[test]
fn exact_approver_public_recovery_survives_process_death_without_claim_receipts() {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    for scheme in [Scheme::Musig2, Scheme::Frost] {
        for prepared in [false, true] {
            for (cut, asynchronous) in [
                Cut::FixedRecoveredApproval,
                Cut::FixedRecoveredApprovalOriginal,
                Cut::FixedRecoveredApprovalRecord,
            ]
            .into_iter()
            .flat_map(|cut| {
                [false, true]
                    .into_iter()
                    .map(move |asynchronous| (cut, asynchronous))
            }) {
                let root = std::env::temp_dir().join(format!(
                    "mdk-approval-recovery-{}-{}",
                    std::process::id(),
                    NEXT.fetch_add(1, Ordering::Relaxed)
                ));
                std::fs::create_dir_all(&root).unwrap();
                let (rig, checked, layout) =
                    super::private_crash_tests::approval_recovery_fixture(scheme, &root, prepared);
                let snapshot = root.join("prefix");
                copy(layout.database.parent().unwrap(), &snapshot);
                let mut live = Ledger::open(&layout, &mut OsEntropy).unwrap();
                let txid = checked.manifest.proposal.txid().unwrap();
                live.musig2_chain_checked(txid, true);
                let marker = TestFileMarker::new(root.join("host"));
                let groups = own_groups(&checked, 1);
                let plan = checked.plan(1, &groups).unwrap();
                let id = plan.id().unwrap();
                let act = fixed_signing::approve(
                    &mut live,
                    &marker,
                    &checked,
                    1,
                    &groups,
                    b"checked originals",
                    &factory(&rig, 1),
                )
                .unwrap();
                let stream =
                    StreamKey::derive(Plane::Table, &[45; 32], &checked.profile.wallet).unwrap();
                let publication = fixed_signing::prepare_approval_publication(
                    &mut live,
                    &checked,
                    id,
                    &stream,
                    &SealKey(rig.owners[1]),
                    1000,
                    &mut FixedEntropy(53),
                )
                .unwrap();
                let original = publication.artifact().seal_json.clone();
                let result = live.fixed_read(act.result.as_ref().unwrap()).unwrap();
                drop(live);
                std::fs::write(
                    snapshot.join("manifest"),
                    checked.manifest.encode().unwrap(),
                )
                .unwrap();
                std::fs::write(snapshot.join("original"), &original).unwrap();
                let restored = StoreLayout::beside(&snapshot, "member");
                let ledger = Ledger::open(&restored, &mut OsEntropy).unwrap();
                let before = ledger.nonce_windows().unwrap();
                let auth = ledger.exact_authorization(&txid).unwrap().unwrap();
                drop(ledger);
                let mut command = std::process::Command::new(std::env::current_exe().unwrap());
                if asynchronous {
                    command.env("MDK_APPROVAL_RECOVERY_ASYNC", "1");
                }
                let output=command.args(["--exact","motion::signing_context::tests::approval_recovery_tests::approval_public_recovery_child","--nocapture"])
                    .env("MDK_APPROVAL_RECOVERY_HOME",&snapshot).env("MDK_APPROVAL_RECOVERY_SCHEME",if scheme==Scheme::Frost {"frost"}else{"musig2"})
                    .env("MDK_APPROVAL_RECOVERY_CUT",cut.name()).output().unwrap();
                use std::os::unix::process::ExitStatusExt;
                assert_eq!(
                    output.status.signal(),
                    Some(6),
                    "{scheme:?}, prepared={prepared}, {}: {}",
                    cut.name(),
                    String::from_utf8_lossy(&output.stderr)
                );
                let mut ledger = Ledger::open(&restored, &mut OsEntropy).unwrap();
                let saved =
                    fixed_signing::recover_approval(&mut ledger, &checked, 1, &stream, &original)
                        .unwrap();
                assert_eq!(
                    ledger.fixed_read(saved.result.as_ref().unwrap()).unwrap(),
                    result
                );
                assert_eq!(
                    ledger
                        .fixed_read(saved.publication.as_ref().unwrap())
                        .unwrap(),
                    original
                );
                let windows = ledger.nonce_windows().unwrap();
                for (window, mask) in &plan.claims {
                    assert_eq!(
                        windows.windows[window].claims,
                        before.windows[window].claims
                    );
                    assert_eq!(windows.windows[window].used() & mask, *mask);
                }
                assert_eq!(
                    ledger
                        .exact_authorization(&txid)
                        .unwrap()
                        .unwrap()
                        .review_commitment,
                    auth.review_commitment
                );
                ledger.checkpoint_journal_for_test().unwrap();
                drop(ledger);
                let mut ledger = Ledger::open(&restored, &mut OsEntropy).unwrap();
                ledger.musig2_chain_checked(txid, true);
                fixed_signing::queue_approval(
                    &mut ledger,
                    &checked,
                    id,
                    &stream,
                    &SealKey(rig.owners[1]),
                    &SealKey(scalar(502)),
                    &[4; 32],
                    1001,
                    &mut FixedEntropy(54),
                )
                .unwrap();
                assert!(ledger.fixed_delivery_projected(id).unwrap());
                assert_eq!(ledger.nonce_windows().unwrap(), windows);
            }
        }
    }
}

/// Public recovery of this member's own approval never adopts a nonce entry
/// that a different local claim already holds. The journal fold retires the
/// whole window as a local retirement and adds no claim receipt, while the
/// recovered public result is still kept. Without the conflict the same
/// recovery only marks the recovered entries as used.
#[test]
fn public_recovery_retires_a_window_that_holds_a_conflicting_claim() {
    use crate::store::{
        fixed_acts::Record as Fixed,
        nonce_windows::{Claim, Record as WindowRecord, Retirement},
        proposal_journal::Record as Journal,
        signing_blobs::{BlobRef, Kind},
    };
    let (_, checked, _, mut ledger, _) = durable_rig(Scheme::Musig2, "recovery-conflict");
    let act = ledger
        .fixed_prepare_act(&checked, 1, &own_groups(&checked, 1), b"originals")
        .unwrap();
    let id = act.plan.id().unwrap();
    let (window, mask) = act.plan.claims[0];
    // The fold checks only the shape of these references, not the files.
    let result = BlobRef {
        history: act.manifest.history,
        execution: act.manifest.execution,
        kind: Kind::FixedApproval,
        length: 1000,
        digest: [21; 32],
    };
    let artifact = BlobRef {
        kind: Kind::FixedPublication,
        digest: [22; 32],
        ..result.clone()
    };
    let recovered = Journal::FixedAct(Fixed::Recovered {
        act: id,
        prepared: None,
        result: result.clone(),
        artifact,
    });
    let own = Claim {
        mask,
        owner: act.plan.manifest,
        transcript: id,
    };
    let foreign = Claim {
        mask,
        owner: [0xAA; 32],
        transcript: [0xBB; 32],
    };
    let base = ledger.fixed_test_journal();

    let mut clean = base.clone();
    clean
        .absorb(recovered.clone())
        .expect("recovery without a conflict is recorded");
    let w = &clean.nonce_windows.windows[&window];
    assert_eq!(w.retired, None, "a window without a conflict stays open");
    assert_eq!(
        w.skipped & mask,
        mask,
        "the recovered entries become unavailable"
    );
    assert!(w.claims.is_empty(), "no claim receipt is made up");

    let mut conflicting = base;
    conflicting
        .absorb(Journal::NonceWindow(WindowRecord::Claimed {
            window,
            claim: foreign,
        }))
        .expect("a claim with no act is recorded");
    conflicting
        .absorb(recovered)
        .expect("the recovery is still recorded");
    let w = &conflicting.nonce_windows.windows[&window];
    assert_eq!(w.retired, Some(Retirement::Local));
    assert_eq!(
        w.claims,
        [foreign],
        "the other claim is kept and none is added"
    );
    assert!(!w.claimed_by(own), "recovery never makes a claim receipt");
    let a = &conflicting.fixed_acts.acts[&id];
    assert_eq!(a.result, Some(result), "the recovered result is kept");
    assert!(
        conflicting.fixed_acts.consumed_txids.contains(&a.txid),
        "the payment counts as having used nonces"
    );
}

/// The same through the production recovery path. Another local claim takes
/// the entry first; then an authenticated original of this member's own
/// approval is recovered. Recovery succeeds and keeps the result, the window
/// is retired as a local retirement, and no claim receipt is written.
#[test]
fn recovering_an_approval_over_a_conflicting_local_claim_retires_the_window() {
    use crate::envelope::{build, payload::Payload};
    use crate::store::nonce_windows::{Claim, Retirement};
    let (mut rig, checked, _, mut ledger, marker) =
        durable_rig(Scheme::Musig2, "recovery-conflict-path");
    let txid = checked.manifest.proposal.txid().unwrap();
    let plan = checked.plan(1, &own_groups(&checked, 1)).unwrap();
    let (window, mask) = plan.claims[0];
    let descriptor = checked
        .manifest
        .offers
        .iter()
        .find(|o| o.id().unwrap() == window)
        .unwrap()
        .legacy_offer()
        .unwrap()
        .descriptor
        .clone();
    // Align the primitive signer with seat 1's real window, as
    // approval_recovery_fixture does, so it can make the approval to recover.
    for index in 0..descriptor.count {
        let nonce = factory(&rig, 1).nonce(&descriptor, index).unwrap();
        rig.nonces.insert((1, window, index), nonce);
    }
    let approval = approve(&mut rig, &checked, 1);
    let foreign = Claim {
        mask,
        owner: [0xAA; 32],
        transcript: [0xBB; 32],
    };
    crate::table::nonce_windows::claim(&mut ledger, &marker, window, &descriptor.scope, foreign)
        .unwrap();
    let stream = StreamKey::derive(Plane::Table, &[45; 32], &checked.profile.wallet).unwrap();
    let original = build::build_seal(
        &stream,
        &SealKey(rig.owners[1]),
        &Payload::FixedSigning {
            wallet_id: checked.profile.wallet,
            unsigned_txid: txid,
            body: approval.encode().unwrap(),
        },
        &checked.profile.wallet,
        1000,
        &mut FixedEntropy(51),
    )
    .unwrap();
    let act =
        fixed_signing::recover_approval(&mut ledger, &checked, 1, &stream, &original).unwrap();
    assert_eq!(
        ledger.fixed_read(act.result.as_ref().unwrap()).unwrap(),
        approval.encode().unwrap(),
        "the recovered result is kept"
    );
    assert!(act.publication.is_some(), "the original is kept");
    let windows = ledger.nonce_windows().unwrap();
    assert_eq!(windows.windows[&window].retired, Some(Retirement::Local));
    assert_eq!(
        windows.windows[&window].claims,
        [foreign],
        "no claim receipt is added"
    );
    assert!(
        ledger.fixed_has_consumption(&txid).unwrap(),
        "the payment counts as having used nonces"
    );
}
