//! Process death inside the production fixed approval path. The host marker
//! lives outside the wallet files and survives the killed process.
use super::*;
use crate::store::{
    latch::LatchState,
    nonce_windows::Claim,
    orderings::{Ledger, LedgerError},
    proposals::{DeclineProof, ExactAuthorization, OriginTerms},
};
use crate::table::{
    cut::Cut,
    fixed_signing,
    member::OsEntropy,
    nonce_marker::{MarkerError, MarkerKey, NonceMarker, TestFileMarker},
    nonce_windows,
    seams::StoreLayout,
};
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

fn parameters(scheme: Scheme) -> (u8, u8, u8) {
    match scheme {
        Scheme::Musig2 => (2, 2, 3),
        Scheme::Frost => (5, 3, 12), // 36 pairs for each approver: two windows.
    }
}

fn prepare(scheme: Scheme, root: &Path) -> (Rig, Checked, StoreLayout) {
    approval_recovery_fixture(scheme, root, true)
}
pub(super) fn approval_recovery_fixture(
    scheme: Scheme,
    root: &Path,
    prepare_act: bool,
) -> (Rig, Checked, StoreLayout) {
    let (members, threshold, inputs) = parameters(scheme);
    let mut rig = fixture(scheme, members, threshold, 0, inputs);
    let layout = StoreLayout::beside(&root.join("wallet"), "member");
    std::fs::create_dir_all(layout.database.parent().unwrap()).unwrap();
    let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    // Admitted roster facts, as in the other storage-boundary fixtures. The
    // protocol tests separately authenticate actual human decline statements.
    ledger.test_wallet_context(rig.context.profile.wallet, threshold, members);
    ledger
        .select_proposal_policy(rig.context.profile.configuration)
        .unwrap();
    let marker = TestFileMarker::new(root.join("host"));
    for index in 0..rig.offers.len() {
        let d = &rig.offers[index].descriptor;
        if d.scope.owner != rig.context.profile.owners[1] {
            continue;
        }
        let d =
            nonce_windows::open(&mut ledger, &marker, d.scope.clone(), d.salt, d.count).unwrap();
        // Keep the primitive oracle's own secret pairs aligned with the real
        // durable windows; the other members remain independently generated.
        for i in 0..d.count {
            let nonce = factory(&rig, 1).nonce(&d, i).unwrap();
            rig.nonces.insert((1, d.id(), i), nonce);
        }
        rig.offers[index] = factory(&rig, 1).offer(d).unwrap();
    }
    let checked = propose(&rig);
    let txid = checked.manifest.proposal.txid().unwrap();
    let identity =
        crate::table::proposal_lifecycle::payment_identity(rig.context.profile.configuration, txid);
    ledger
        .prepare_motion_with_origin(
            &crate::motion::header::Header {
                txid,
                memo: String::new(),
                proposer_slot: 0,
                replaces: None,
            },
            &rig.proposal.psbt,
            &OriginTerms {
                proof: vec![2; 166],
                terms_id: identity,
                header_digest: identity,
            },
        )
        .unwrap();
    ledger
        .fixed_prepare_signing_payment(txid, checked.profile(), checked.baseline(), 1)
        .unwrap();
    crate::table::fixed_proposing::authorize_payment(
        &mut ledger,
        &ExactAuthorization {
            txid,
            outpoints: Psbt::deserialize(&rig.proposal.psbt)
                .unwrap()
                .unsigned_tx
                .input
                .iter()
                .map(|i| i.previous_output)
                .collect(),
            baseline_commitment: checked.baseline(),
            review_commitment: checked.review_commitment(),
            terms_id: Some(identity),
            incarnation: 1,
            recovered: false,
            state: LatchState::Signing,
        },
    )
    .unwrap();
    if prepare_act {
        let act = ledger
            .fixed_prepare_act(&checked, 1, &own_groups(&checked, 1), b"checked originals")
            .unwrap();
        assert_eq!(
            act.plan.claims.len(),
            if scheme == Scheme::Frost { 2 } else { 1 }
        );
    }
    std::fs::write(root.join("manifest"), checked.manifest.encode().unwrap()).unwrap();
    drop(ledger);
    (rig, checked, layout)
}

struct CountedMarker {
    inner: TestFileMarker,
    consumes: AtomicUsize,
}
impl NonceMarker for CountedMarker {
    fn bind_proposal(&self, key: MarkerKey, manifest: [u8; 32]) -> Result<(), MarkerError> {
        self.inner.bind_proposal(key, manifest)
    }
    fn installation_binding(&self, history: [u8; 32]) -> Result<[u8; 32], MarkerError> {
        self.inner.installation_binding(history)
    }
    fn read(&self, key: MarkerKey) -> Result<Option<u64>, MarkerError> {
        self.inner.read(key)
    }
    fn advance(&self, key: MarkerKey, value: u64) -> Result<(), MarkerError> {
        self.inner.advance(key, value)
    }
    fn consume(&self, key: MarkerKey, expected: u64, value: u64) -> Result<(), MarkerError> {
        self.consumes.fetch_add(1, Ordering::Relaxed);
        self.inner.consume(key, expected, value)
    }
    fn remove(&self, key: MarkerKey) -> Result<(), MarkerError> {
        self.inner.remove(key)
    }
}

#[test]
fn fixed_private_crash_child() {
    let Ok(home) = std::env::var("MDK_FIXED_PRIVATE_HOME") else {
        return;
    };
    let root = Path::new(&home);
    let scheme = if std::env::var("MDK_FIXED_PRIVATE_SCHEME").unwrap() == "frost" {
        Scheme::Frost
    } else {
        Scheme::Musig2
    };
    let (members, threshold, inputs) = parameters(scheme);
    let rig = fixture(scheme, members, threshold, 0, inputs);
    let checked = rig
        .context
        .check(
            Manifest::decode(&std::fs::read(root.join("manifest")).unwrap()).unwrap(),
            0,
        )
        .unwrap();
    let layout = StoreLayout::beside(&root.join("wallet"), "member");
    let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    ledger.musig2_chain_checked(checked.manifest.proposal.txid().unwrap(), true);
    let marker = TestFileMarker::new(root.join("host"));
    std::env::set_var(
        Cut::VARIABLE,
        std::env::var("MDK_FIXED_PRIVATE_CUT").unwrap(),
    );
    fixed_signing::approve(
        &mut ledger,
        &marker,
        &checked,
        1,
        &own_groups(&checked, 1),
        b"checked originals",
        &factory(&rig, 1),
    )
    .unwrap();
    panic!("requested private signing cut was not reached");
}

#[test]
fn musig2_private_multi_input_process_death_preserves_exact_nonce_ownership() {
    matrix(Scheme::Musig2);
}

#[test]
fn frost_private_multi_window_process_death_preserves_exact_nonce_ownership() {
    matrix(Scheme::Frost);
}

fn matrix(scheme: Scheme) {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let mut cuts = vec![
        (Cut::FixedAfterHostClaim, 1, false),
        (Cut::FixedAfterNonceClaim, 1, true),
        (Cut::FixedBeforeApprovalSave, 1, true),
        (Cut::FixedApprovalSlotSynced, 1, true),
        (Cut::FixedApprovalInstalled, 1, true),
        (Cut::FixedAfterApprovalSaved, 1, true),
    ];
    if scheme == Scheme::Frost {
        cuts.extend([
            (Cut::FixedAfterHostClaim, 2, false),
            (Cut::FixedAfterNonceClaim, 2, true),
        ]);
    }
    for (cut, occurrence, resumable) in cuts {
        let root = std::env::temp_dir().join(format!(
            "mdk-fixed-private-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&root).unwrap();
        let (mut rig, checked, layout) = prepare(scheme, &root);
        let groups = own_groups(&checked, 1);
        let plan = checked.plan(1, &groups).unwrap();
        let id = plan.id().unwrap();
        let expected = approve(&mut rig, &checked, 1).encode().unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "motion::signing_context::tests::private_crash_tests::fixed_private_crash_child",
                "--nocapture",
            ])
            .env("MDK_FIXED_PRIVATE_HOME", &root)
            .env(
                "MDK_FIXED_PRIVATE_SCHEME",
                if scheme == Scheme::Frost {
                    "frost"
                } else {
                    "musig2"
                },
            )
            .env("MDK_FIXED_PRIVATE_CUT", cut.name())
            .env("BITCOIN_MDK_ROUNDTABLE_CUT_HIT", occurrence.to_string())
            .output()
            .unwrap();
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(
            output.status.signal(),
            Some(6),
            "{} hit {} did not abort: {} {}",
            cut.name(),
            occurrence,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
        let txid = checked.manifest.proposal.txid().unwrap();
        let auth = ledger.exact_authorization(&txid).unwrap().unwrap();
        assert!(!auth.recovered);
        assert_eq!(auth.review_commitment, checked.review_commitment());
        let generation = ledger
            .proposal_lifecycle(&txid)
            .unwrap()
            .unwrap()
            .generation;
        let before_decline = ledger.proposal_lifecycle(&txid).unwrap();
        let before_work = ledger.fixed_test_journal().fixed_acts;
        assert_eq!(
            ledger.commit_local_decline(
                &txid,
                &DeclineProof {
                    slot: 1,
                    proof: vec![4; 135]
                },
                [17; 32],
                generation,
                1000,
                None,
                None
            ),
            Err(LedgerError::ProposalIneligible),
            "{}: a missing journal receipt does not establish unused host nonces",
            cut.name(),
        );
        assert_eq!(ledger.proposal_lifecycle(&txid).unwrap(), before_decline);
        assert_eq!(ledger.fixed_test_journal().fixed_acts, before_work);
        ledger.musig2_chain_checked(txid, true);
        let marker = CountedMarker {
            inner: TestFileMarker::new(root.join("host")),
            consumes: AtomicUsize::new(0),
        };
        let before = ledger.nonce_windows().unwrap();
        let remaining = plan
            .claims
            .iter()
            .filter(|(w, m)| {
                !before.windows[w].claimed_by(Claim {
                    mask: *m,
                    owner: plan.manifest,
                    transcript: id,
                })
            })
            .count();
        let result = fixed_signing::approve(
            &mut ledger,
            &marker,
            &checked,
            1,
            &groups,
            b"checked originals",
            &factory(&rig, 1),
        );
        if !resumable {
            assert!(
                result.is_err(),
                "host bits without the exact receipt cannot authorize signing"
            );
            assert!(ledger.fixed_act(id).unwrap().result.is_none());
            assert!(ledger.fixed_has_consumption(&txid).unwrap());
            assert_eq!(
                marker.consumes.load(Ordering::Relaxed),
                0,
                "reconciliation must precede all remaining consumption"
            );
            assert!(fixed_signing::approve(
                &mut ledger,
                &marker,
                &checked,
                1,
                &groups,
                b"checked originals",
                &factory(&rig, 1)
            )
            .is_err());
            continue;
        }
        let saved = result
            .unwrap_or_else(|e| panic!("{} hit {} failed recovery: {e:?}", cut.name(), occurrence));
        let body = ledger.fixed_read(saved.result.as_ref().unwrap()).unwrap();
        assert_eq!(
            body, expected,
            "the exact same group/input shares must be recovered"
        );
        assert_eq!(
            marker.consumes.load(Ordering::Relaxed),
            remaining,
            "durable claims must never call consume again"
        );
        let mut approvals = vec![checked
            .verify_approval(Approval::decode(&body).unwrap(), 1)
            .unwrap()];
        if scheme == Scheme::Frost {
            let other = approve(&mut rig, &checked, 4);
            approvals.push(checked.verify_approval(other, 4).unwrap());
        }
        verify_final(
            &rig.context,
            &checked.aggregate(&approvals).unwrap().unwrap(),
        );
        let windows = ledger.nonce_windows().unwrap();
        ledger.checkpoint_journal_for_test().unwrap();
        drop(ledger);
        let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
        let again = fixed_signing::approve(
            &mut ledger,
            &marker,
            &checked,
            1,
            &groups,
            b"checked originals",
            &factory(&rig, 1),
        )
        .unwrap();
        assert_eq!(
            ledger.fixed_read(again.result.as_ref().unwrap()).unwrap(),
            body
        );
        assert_eq!(ledger.nonce_windows().unwrap(), windows);
        assert_eq!(marker.consumes.load(Ordering::Relaxed), remaining);
    }
}

/// Child half of the queue test: reopen the parent's store and queue the
/// saved approval with one cut armed. Does nothing unless the parent named
/// a store.
#[test]
fn fixed_queue_crash_child() {
    let Ok(home) = std::env::var("MDK_FIXED_QUEUE_HOME") else {
        return;
    };
    let root = Path::new(&home);
    let scheme = if std::env::var("MDK_FIXED_QUEUE_SCHEME").unwrap() == "frost" {
        Scheme::Frost
    } else {
        Scheme::Musig2
    };
    let (members, threshold, inputs) = parameters(scheme);
    let rig = fixture(scheme, members, threshold, 0, inputs);
    let checked = rig
        .context
        .check(
            Manifest::decode(&std::fs::read(root.join("manifest")).unwrap()).unwrap(),
            0,
        )
        .unwrap();
    let mut ledger = Ledger::open(
        &StoreLayout::beside(&root.join("wallet"), "member"),
        &mut OsEntropy,
    )
    .unwrap();
    ledger.musig2_chain_checked(checked.manifest.proposal.txid().unwrap(), true);
    let id = checked
        .plan(1, &own_groups(&checked, 1))
        .unwrap()
        .id()
        .unwrap();
    std::env::set_var(Cut::VARIABLE, std::env::var("MDK_FIXED_QUEUE_CUT").unwrap());
    let _ = queue(&mut ledger, &rig, &checked, id, 1001, 51);
    panic!("requested approval queue cut was not reached");
}

/// Queue the saved approval the way `fixed_commit_approval` does
/// (fixed_session.rs, `queue_approval` call): member seal 1, a separate publisher.
fn queue(
    ledger: &mut Ledger,
    rig: &Rig,
    checked: &Checked,
    id: [u8; 32],
    now: u64,
    seed: u8,
) -> Result<[u8; 32], fixed_signing::Error> {
    let stream = crate::crypto::stream::StreamKey::derive(
        crate::crypto::stream::Plane::Table,
        &[45; 32],
        &checked.profile.wallet,
    )
    .unwrap();
    fixed_signing::queue_approval(
        ledger,
        checked,
        id,
        &stream,
        &SealKey(rig.owners[1]),
        &SealKey(scalar(500)),
        &[3; 32],
        now,
        &mut FixedEntropy(seed),
    )
}

/// Approve in this process over the durable host folder and return the act
/// id and the saved approval bytes.
fn approve_saved(
    rig: &Rig,
    checked: &Checked,
    layout: &StoreLayout,
    root: &Path,
) -> ([u8; 32], Vec<u8>) {
    let mut ledger = Ledger::open(layout, &mut OsEntropy).unwrap();
    ledger.musig2_chain_checked(checked.manifest.proposal.txid().unwrap(), true);
    let act = fixed_signing::approve(
        &mut ledger,
        &TestFileMarker::new(root.join("host")),
        checked,
        1,
        &own_groups(checked, 1),
        b"checked originals",
        &factory(rig, 1),
    )
    .unwrap();
    let body = ledger.fixed_read(act.result.as_ref().unwrap()).unwrap();
    (act.plan.id().unwrap(), body)
}

/// Outgoing messages that carry a saved contribution for `txid`.
fn owed_approvals(ledger: &Ledger, txid: &bitcoin::Txid) -> i64 {
    use bitcoin::hashes::Hash as _;
    ledger
        .connection()
        .query_row(
            "SELECT COUNT(*) FROM outbox o JOIN musig2_delivery d ON d.event=o.event_id WHERE o.txid=?1",
            [txid.to_byte_array().as_slice()],
            |row| row.get(0),
        )
        .unwrap()
}

/// The host masks of the plan's windows, keyed as nonce_windows.rs:44-49 keys them.
fn plan_masks(ledger: &Ledger, root: &Path, checked: &Checked) -> Vec<Option<u64>> {
    let marker = TestFileMarker::new(root.join("host"));
    let history =
        crate::motion::nonce_window::digest(b"consumption-marker", &ledger.history_identity());
    checked
        .plan(1, &own_groups(checked, 1))
        .unwrap()
        .claims
        .iter()
        .map(|(window, _)| {
            marker
                .read(MarkerKey {
                    history,
                    stream: *window,
                })
                .unwrap()
        })
        .collect()
}

/// Every file under the signing store, so a crashed publication that left an
/// object behind is visible.
fn signing_files(path: &Path) -> usize {
    std::fs::read_dir(path).map_or(0, |entries| {
        entries
            .map(|entry| {
                let entry = entry.unwrap();
                if entry.file_type().unwrap().is_dir() {
                    signing_files(&entry.path())
                } else {
                    1
                }
            })
            .sum()
    })
}

#[test]
fn musig2_approval_queue_process_death_owes_the_approval_once() {
    queue_matrix(Scheme::Musig2);
}

#[test]
fn frost_approval_queue_process_death_owes_the_approval_once() {
    queue_matrix(Scheme::Frost);
}

/// Queueing a saved approval survives process death at every durable step:
/// its original installed, referenced, released, and queued. After the
/// reopen the saved approval is unchanged and never signed again, no nonce
/// state or host mask moved, and the approval is owed once or not yet. The
/// next queue call finishes with one retained original (the saved one, if it
/// was saved), exactly one owed message, and no file left behind; repeating
/// it and a checkpointed reopen change nothing.
fn queue_matrix(scheme: Scheme) {
    use std::os::unix::process::ExitStatusExt;
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let name = if scheme == Scheme::Frost {
        "frost"
    } else {
        "musig2"
    };
    let home = || {
        let root = std::env::temp_dir().join(format!(
            "mdk-fixed-queue-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&root).unwrap();
        root
    };
    // A run that never dies: how many signing files a finished queue leaves.
    let reference_files = {
        let root = home();
        let (rig, checked, layout) = prepare(scheme, &root);
        let (id, _) = approve_saved(&rig, &checked, &layout, &root);
        let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
        ledger.musig2_chain_checked(checked.manifest.proposal.txid().unwrap(), true);
        queue(&mut ledger, &rig, &checked, id, 1001, 51).unwrap();
        signing_files(&layout.signing)
    };
    for cut in [
        Cut::FixedPublicationInstalled,
        Cut::FixedPublicationSaved,
        Cut::FixedApprovalReleased,
        Cut::FixedApprovalQueued,
    ] {
        let label = format!("{name} {}", cut.name());
        let root = home();
        let (rig, checked, layout) = prepare(scheme, &root);
        let txid = checked.manifest.proposal.txid().unwrap();
        let (id, body) = approve_saved(&rig, &checked, &layout, &root);
        let (windows, masks) = {
            let ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
            (
                ledger.nonce_windows().unwrap(),
                plan_masks(&ledger, &root, &checked),
            )
        };
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "motion::signing_context::tests::private_crash_tests::fixed_queue_crash_child",
                "--nocapture",
            ])
            .env("MDK_FIXED_QUEUE_HOME", &root)
            .env("MDK_FIXED_QUEUE_SCHEME", name)
            .env("MDK_FIXED_QUEUE_CUT", cut.name())
            .output()
            .unwrap();
        assert_eq!(
            output.status.signal(),
            Some(6),
            "{label}: the child did not die at its cut: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        // Right after the reopen.
        let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
        let act = ledger.fixed_act(id).unwrap();
        assert_eq!(
            ledger.fixed_read(act.result.as_ref().unwrap()).unwrap(),
            body,
            "{label}: the saved approval changed"
        );
        assert_eq!(
            ledger.nonce_windows().unwrap(),
            windows,
            "{label}: queueing moved nonce state"
        );
        assert_eq!(
            plan_masks(&ledger, &root, &checked),
            masks,
            "{label}: queueing moved a host mask"
        );
        let (published, released, queued) = match cut {
            Cut::FixedPublicationInstalled => (false, false, false),
            Cut::FixedPublicationSaved => (true, false, false),
            Cut::FixedApprovalReleased => (true, true, false),
            _ => (true, true, true),
        };
        assert_eq!(act.publication.is_some(), published, "{label}");
        assert_eq!(act.released.is_some(), released, "{label}");
        assert_eq!(
            owed_approvals(&ledger, &txid),
            i64::from(queued),
            "{label}: the approval is owed once or not yet"
        );
        assert_eq!(
            ledger.fixed_delivery_projected(id).unwrap(),
            queued,
            "{label}"
        );
        let original = act
            .publication
            .as_ref()
            .map(|r| ledger.fixed_read(r).unwrap());

        // Approving again reads the saved approval and claims nothing.
        ledger.musig2_chain_checked(txid, true);
        let counted = CountedMarker {
            inner: TestFileMarker::new(root.join("host")),
            consumes: AtomicUsize::new(0),
        };
        let again = fixed_signing::approve(
            &mut ledger,
            &counted,
            &checked,
            1,
            &own_groups(&checked, 1),
            b"checked originals",
            &factory(&rig, 1),
        )
        .unwrap();
        assert_eq!(
            ledger.fixed_read(again.result.as_ref().unwrap()).unwrap(),
            body,
            "{label}: the approval was signed again"
        );
        assert_eq!(
            counted.consumes.load(Ordering::Relaxed),
            0,
            "{label}: a saved approval claimed a nonce"
        );

        // The next queue call finishes: one original, owed once, no leftovers.
        let logical = queue(&mut ledger, &rig, &checked, id, 1002, 52)
            .unwrap_or_else(|e| panic!("{label}: queueing again failed: {e:?}"));
        let act = ledger.fixed_act(id).unwrap();
        let seal = ledger
            .fixed_read(act.publication.as_ref().unwrap())
            .unwrap();
        if let Some(original) = &original {
            assert_eq!(
                &seal, original,
                "{label}: a second original replaced the saved one"
            );
        }
        let retained = ledger.retained_artifacts(&txid).unwrap();
        assert_eq!(
            retained.len(),
            1,
            "{label}: not exactly one retained original"
        );
        assert_eq!(retained[0].logical_id, logical, "{label}");
        assert_eq!(
            retained[0].seal_json, seal,
            "{label}: the retained original is not the saved one"
        );
        assert_eq!(
            owed_approvals(&ledger, &txid),
            1,
            "{label}: the approval is not owed exactly once"
        );
        assert!(ledger.fixed_delivery_projected(id).unwrap(), "{label}");
        assert_eq!(
            signing_files(&layout.signing),
            reference_files,
            "{label}: a crashed step left a file"
        );
        assert_eq!(ledger.nonce_windows().unwrap(), windows, "{label}");
        assert_eq!(plan_masks(&ledger, &root, &checked), masks, "{label}");

        // Repeating it, and a checkpointed reopen, change nothing.
        assert_eq!(
            queue(&mut ledger, &rig, &checked, id, 1003, 53).unwrap(),
            logical,
            "{label}"
        );
        assert_eq!(
            owed_approvals(&ledger, &txid),
            1,
            "{label}: a repeated queue owed it twice"
        );
        ledger.checkpoint_journal_for_test().unwrap();
        drop(ledger);
        let ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
        assert!(ledger.fixed_delivery_projected(id).unwrap(), "{label}");
        assert_eq!(owed_approvals(&ledger, &txid), 1, "{label}");
        assert_eq!(ledger.nonce_windows().unwrap(), windows, "{label}");
    }
}
