use super::*;
use crate::store::{
    latch::LatchState,
    orderings::Ledger,
    proposals::{ExactAuthorization, OriginTerms},
};
use crate::table::{fixed_proposing, member::OsEntropy, seams::StoreLayout};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

fn prepared(scheme: Scheme, label: &str) -> (Rig, PreparedProposal, StoreLayout, Ledger) {
    proposer_fixture(scheme, label, true)
}
fn proposer_fixture(
    scheme: Scheme,
    label: &str,
    bind_plan: bool,
) -> (Rig, PreparedProposal, StoreLayout, Ledger) {
    let (n, t) = if scheme == Scheme::Frost {
        (5, 3)
    } else {
        (3, 3)
    };
    let rig = fixture(
        scheme,
        n,
        t,
        0,
        if scheme == Scheme::Frost { 12 } else { 3 },
    );
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let root = std::env::temp_dir().join(format!(
        "mdk-proposer-{label}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&root).unwrap();
    let layout = StoreLayout::beside(&root, "member");
    let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    ledger.test_wallet_context(rig.context.profile.wallet, t, n);
    ledger
        .select_proposal_policy(rig.context.profile.configuration)
        .unwrap();
    let txid = rig.proposal.txid().unwrap();
    let identity =
        crate::table::proposal_lifecycle::payment_identity(rig.context.profile.configuration, txid);
    ledger
        .prepare_motion_with_origin(
            &crate::motion::header::Header {
                txid,
                proposer_slot: 0,
                memo: String::new(),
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
    let plan = rig
        .context
        .prepare_proposal(rig.proposal.clone(), rig.offers.clone(), rig.layout.clone())
        .unwrap();
    let tx = Psbt::deserialize(&rig.proposal.psbt).unwrap().unsigned_tx;
    if bind_plan {
        fixed_proposing::authorize(
            &mut ledger,
            &plan,
            &ExactAuthorization {
                txid,
                outpoints: tx.input.iter().map(|i| i.previous_output).collect(),
                baseline_commitment: plan.baseline(),
                review_commitment: plan.review().unwrap(),
                terms_id: Some(identity),
                incarnation: 1,
                recovered: false,
                state: LatchState::Signing,
            },
        )
        .unwrap();
    } else {
        ledger
            .fixed_prepare_signing_payment(txid, plan.profile(), plan.baseline(), 0)
            .unwrap();
        authorize_proposer(&mut ledger, &plan);
    }
    (rig, plan, layout, ledger)
}

#[test]
fn waiting_approval_copied_to_another_host_cannot_create_a_second_proposer_root() {
    use crate::table::nonce_marker::{self, MemoryMarker};
    for scheme in [Scheme::Musig2, Scheme::Frost] {
        nonce_marker::install_for_this_thread(std::sync::Arc::new(MemoryMarker::default()));
        let (rig, plan, layout, ledger) = proposer_fixture(scheme, "waiting-prefix", false);
        let txid = plan.txid().unwrap();
        assert!(ledger
            .fixed_proposer_for_payment(&txid, 0)
            .unwrap()
            .is_none());
        let approval = ledger.exact_authorization(&txid).unwrap();
        assert!(approval.is_some());
        drop(ledger);
        let root = layout.database.parent().unwrap();
        let prefix = root.with_extension("waiting-copy");
        copy_directory(root, &prefix);
        let mut live = Ledger::open(&layout, &mut OsEntropy).unwrap();
        live.musig2_chain_checked(txid, true);
        let first = fixed_proposing::produce(
            &mut live,
            &rig.context,
            &plan,
            rig.keys.secret(0),
            &mut FixedEntropy(117),
        )
        .unwrap();
        let stream = crate::crypto::stream::StreamKey::derive(
            crate::crypto::stream::Plane::Table,
            &[45; 32],
            &rig.context.profile.wallet,
        )
        .unwrap();
        fixed_proposing::queue(
            &mut live,
            &first,
            plan.id().unwrap(),
            &stream,
            &SealKey(rig.owners[0]),
            &SealKey(scalar(503)),
            &[4; 32],
            1000,
            8,
            &mut FixedEntropy(118),
        )
        .unwrap();
        let originals_bytes = live
            .fixed_read(
                live.fixed_proposer(plan.id().unwrap())
                    .unwrap()
                    .originals
                    .as_ref()
                    .unwrap(),
            )
            .unwrap();
        let originals = fixed_proposing::decode_originals(&originals_bytes).unwrap();
        drop(live);
        nonce_marker::install_for_this_thread(std::sync::Arc::new(MemoryMarker::default()));
        let mut copied =
            Ledger::open(&StoreLayout::beside(&prefix, "member"), &mut OsEntropy).unwrap();
        copied.musig2_chain_checked(txid, true);
        assert_eq!(copied.exact_authorization(&txid).unwrap(), approval);
        assert!(
            fixed_proposing::produce(
                &mut copied,
                &rig.context,
                &plan,
                rig.keys.secret(0),
                &mut FixedEntropy(119)
            )
            .is_err(),
            "waiting intent must remain pinned to its original host before any plan exists"
        );
        assert!(
            copied
                .fixed_proposer_for_payment(&txid, 0)
                .unwrap()
                .is_none(),
            "refusal must precede allocating a conflicting plan"
        );
        assert!(copied.owed().unwrap().is_empty());
        fixed_proposing::recover_originals(
            &mut copied,
            &rig.context,
            &plan,
            &first,
            &stream,
            &originals,
        )
        .unwrap();
        let recovered = copied.fixed_proposer(plan.id().unwrap()).unwrap();
        assert_eq!(
            copied
                .fixed_read(recovered.manifest.as_ref().unwrap())
                .unwrap(),
            first.manifest().encode().unwrap()
        );
        assert_eq!(
            copied
                .fixed_read(recovered.originals.as_ref().unwrap())
                .unwrap(),
            originals_bytes
        );
        assert_eq!(
            copied.fixed_payment(&txid).unwrap().unwrap().proposer_host,
            Some(recovered.host_binding)
        );
        let auth = copied.exact_authorization(&txid).unwrap().unwrap();
        assert_eq!(
            auth.review_commitment,
            approval.as_ref().unwrap().review_commitment
        );
        assert!(!auth.recovered);
        copied.checkpoint_journal_for_test().unwrap();
    }
}

#[test]
fn waiting_consent_and_host_fence_are_one_canonical_immutable_record() {
    use crate::store::{journal_state, proposal_journal::Record};
    let (_, plan, _, ledger) = proposer_fixture(Scheme::Musig2, "host-fence-record", false);
    let txid = plan.txid().unwrap();
    let auth = ledger.exact_authorization(&txid).unwrap().unwrap();
    let binding = ledger
        .fixed_payment(&txid)
        .unwrap()
        .unwrap()
        .proposer_host
        .unwrap();
    let record = Record::FixedPaymentAuthorization {
        authorization: auth.clone(),
        host_binding: binding,
    };
    let bytes = record.encode().unwrap();
    assert_eq!(Record::decode(&bytes), Some(record.clone()));
    for end in 0..bytes.len() {
        assert!(Record::decode(&bytes[..end]).is_none());
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(Record::decode(&trailing).is_none());
    assert!(Record::FixedPaymentAuthorization {
        authorization: auth.clone(),
        host_binding: [0; 32]
    }
    .encode()
    .is_none());
    let mut recovered = auth.clone();
    recovered.recovered = true;
    assert!(Record::FixedPaymentAuthorization {
        authorization: recovered,
        host_binding: binding
    }
    .encode()
    .is_none());
    let index = ledger.fixed_test_journal();
    let before = journal_state::encode(&index).unwrap();
    let mut changed = index.clone();
    assert!(changed
        .absorb(Record::FixedPaymentAuthorization {
            authorization: auth.clone(),
            host_binding: [199; 32]
        })
        .is_none());
    assert_eq!(journal_state::encode(&changed).unwrap(), before);
    let mut invalid = auth;
    invalid.outpoints.clear();
    assert!(changed
        .absorb(Record::FixedPaymentAuthorization {
            authorization: invalid,
            host_binding: binding
        })
        .is_none());
    assert_eq!(
        journal_state::encode(&changed).unwrap(),
        before,
        "a failed approval cannot partially bind a host"
    );
}

fn copy_directory(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    std::fs::set_permissions(to, std::fs::metadata(from).unwrap().permissions()).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_directory(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

fn produce_test(
    resumable: bool,
    ledger: &mut Ledger,
    context: &Context,
    plan: &PreparedProposal,
    secret: Secret<'_>,
    entropy: &mut impl Entropy,
) -> Result<Checked, crate::table::fixed_signing::Error> {
    if resumable {
        use crate::store::orderings::{journal_worker, ProposerOutputFlight, ProposerPublicOutput};
        use std::{
            task::Poll,
            time::{Duration, Instant},
        };
        if let Some(saved) = fixed_proposing::saved(ledger, context, plan)? {
            return Ok(saved);
        }
        let lane = journal_worker::Reservation::new()?;
        let read = ledger.proposer_output_read()?;
        let marker = crate::table::nonce_marker::installed();
        let (restored, signed) =
            fixed_proposing::output(ledger, context, plan, marker.as_deref(), |permit| {
                context
                    .sign_proposal(permit, secret, entropy)
                    .map_err(|_| crate::table::fixed_signing::Error::Crypto)
            })?;
        let public = ProposerPublicOutput::new(ledger, restored, signed, marker);
        let mut flight = ProposerOutputFlight::new(ledger, read, public, lane);
        let until = Instant::now() + Duration::from_secs(10);
        loop {
            match flight.poll(ledger) {
                Poll::Pending => {
                    assert!(Instant::now() < until);
                    std::thread::sleep(Duration::from_millis(1));
                }
                Poll::Ready(result) => {
                    result?;
                    break;
                }
            }
        }
        return fixed_proposing::saved(ledger, context, plan)?
            .ok_or(crate::table::fixed_signing::Error::Binding);
    }
    let _ = resumable;
    fixed_proposing::produce(ledger, context, plan, secret, entropy)
}

fn persist_publication_test(
    ledger: &mut Ledger,
    checked: &Checked,
    id: [u8; 32],
    stream: &crate::crypto::stream::StreamKey,
    member: &impl crate::socket::seams::StreamSigner,
    now: u64,
    entropy: &mut impl Entropy,
) {
    use crate::store::orderings::journal_worker;
    use std::{
        sync::Arc,
        task::Poll,
        time::{Duration, Instant},
    };
    if ledger.fixed_proposer(id).unwrap().released.is_some() {
        return;
    }
    let lane = journal_worker::Reservation::new().unwrap();
    let publication =
        fixed_proposing::publication(ledger, checked, id, stream, member, now, entropy).unwrap();
    let owner = Arc::new(());
    let mut job = ledger
        .prepare_proposer_publication(
            publication,
            lane,
            Arc::downgrade(&owner),
            crate::socket::hub::Authority::adopted(),
        )
        .unwrap();
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        match job.poll(ledger) {
            Poll::Ready(result) => {
                result.unwrap();
                break;
            }
            Poll::Pending => {
                assert!(Instant::now() < until);
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
}

#[test]
fn fixed_proposer_process_child() {
    let Ok(home) = std::env::var("MDK_FIXED_PROPOSER_HOME") else {
        return;
    };
    use crate::table::{cut::Cut, nonce_marker};
    nonce_marker::install_for_this_thread(std::sync::Arc::new(nonce_marker::TestFileMarker::new(
        std::env::var("MDK_FIXED_PROPOSER_HOST").unwrap().into(),
    )));
    let scheme = if std::env::var("MDK_FIXED_PROPOSER_SCHEME").unwrap() == "frost" {
        Scheme::Frost
    } else {
        Scheme::Musig2
    };
    let rig = if scheme == Scheme::Frost {
        fixture(scheme, 5, 3, 0, 12)
    } else {
        fixture(scheme, 3, 3, 0, 3)
    };
    let root = Path::new(&home);
    let layout = StoreLayout::beside(root, "member");
    let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    let plan = rig
        .context
        .restore_proposal(&std::fs::read(root.join("crash-plan")).unwrap())
        .unwrap();
    ledger.musig2_chain_checked(plan.txid().unwrap(), true);
    std::env::set_var(
        Cut::VARIABLE,
        std::env::var("MDK_FIXED_PROPOSER_CUT").unwrap(),
    );
    if std::env::var_os("MDK_FIXED_PROPOSER_RECOVER").is_some() {
        let checked = rig
            .context
            .check(
                Manifest::decode(&std::fs::read(root.join("recover-manifest")).unwrap()).unwrap(),
                0,
            )
            .unwrap();
        let originals = fixed_proposing::decode_originals(
            &std::fs::read(root.join("recover-originals")).unwrap(),
        )
        .unwrap();
        let stream = crate::crypto::stream::StreamKey::derive(
            crate::crypto::stream::Plane::Table,
            &[45; 32],
            &rig.context.profile.wallet,
        )
        .unwrap();
        fixed_proposing::recover_originals(
            &mut ledger,
            &rig.context,
            &plan,
            &checked,
            &stream,
            &originals,
        )
        .unwrap();
        panic!("public recovery cut was not reached");
    }
    let checked = produce_test(
        std::env::var("MDK_FIXED_PROPOSER_ASYNC").is_ok_and(|v| v == "1"),
        &mut ledger,
        &rig.context,
        &plan,
        rig.keys.secret(0),
        &mut FixedEntropy(111),
    )
    .unwrap();
    let stream = crate::crypto::stream::StreamKey::derive(
        crate::crypto::stream::Plane::Table,
        &[45; 32],
        &rig.context.profile.wallet,
    )
    .unwrap();
    if std::env::var("MDK_FIXED_PROPOSER_PUBLICATION_ASYNC").is_ok_and(|v| v == "1") {
        persist_publication_test(
            &mut ledger,
            &checked,
            plan.id().unwrap(),
            &stream,
            &SealKey(rig.owners[0]),
            1000,
            &mut FixedEntropy(112),
        );
    }
    if std::env::var("MDK_FIXED_PROPOSER_QUEUE_ASYNC").is_ok_and(|v| v == "1") {
        let mut count = 0;
        while let Some(input) = fixed_proposing::next_queue_input(
            &ledger,
            &checked,
            plan.id().unwrap(),
            &stream,
            &SealKey(rig.owners[0]),
            &SealKey(scalar(503)),
            &[4; 32],
            1000,
            &mut FixedEntropy(112),
        )
        .unwrap()
        {
            count += 1;
            let mut expected = input.event.to_vec();
            expected.extend(input.artifact.logical_id);
            expected.extend(&input.body);
            std::fs::write(root.join(format!("queue-expected-{count}")), expected).unwrap();
            queue_projection_test(&mut ledger, input, rig.context.profile.wallet);
        }
        panic!("proposer queue cut was not reached");
    }
    fixed_proposing::queue(
        &mut ledger,
        &checked,
        plan.id().unwrap(),
        &stream,
        &SealKey(rig.owners[0]),
        &SealKey(scalar(503)),
        &[4; 32],
        1000,
        8,
        &mut FixedEntropy(112),
    )
    .unwrap();
    panic!("proposer process cut was not reached");
}

#[test]
fn musig2_proposer_process_death_preserves_the_publication_binding() {
    proposer_process_matrix(Scheme::Musig2, false, false, false);
}

#[test]
fn frost_proposer_process_death_preserves_the_publication_binding() {
    proposer_process_matrix(Scheme::Frost, false, false, false);
}

#[test]
fn tally_proposer_output_process_death_recovers_exact_public_bytes_before_key_access() {
    for scheme in [Scheme::Musig2, Scheme::Frost] {
        proposer_process_matrix(scheme, true, false, false);
    }
}

#[test]
fn tally_proposer_publication_process_death_recovers_exact_originals_without_sealing_keys() {
    for scheme in [Scheme::Musig2, Scheme::Frost] {
        proposer_process_matrix(scheme, true, true, false);
    }
}

#[test]
fn tally_proposer_queue_process_death_preserves_exact_fragments_and_credit() {
    for scheme in [Scheme::Musig2, Scheme::Frost] {
        proposer_process_matrix(scheme, true, true, true);
    }
}

fn queue_projection_test(
    ledger: &mut Ledger,
    input: crate::store::orderings::proposer_queue::Input,
    wallet: [u8; 32],
) {
    use crate::store::TallyIntakeExecution;
    let scope = roundtable_core::runtime::identity::Scope::new(
        roundtable_core::Network::Regtest,
        wallet,
        input.artifact.author.serialize(),
        ledger.history_identity(),
    )
    .unwrap();
    let mut execution = TallyIntakeExecution::test_new(
        scope,
        crate::elapsed::Deadline::after(std::time::Duration::from_secs(5)).unwrap(),
        1,
    );
    execution
        .run_proposer(ledger, input, &TallyIntakeExecution::test_admission())
        .unwrap();
    assert!(execution.receipts().accounted());
}

fn proposer_process_matrix(
    scheme: Scheme,
    resumable: bool,
    publication_async: bool,
    queue_async: bool,
) {
    use crate::table::{cut::Cut, nonce_marker};
    use bitcoin::hashes::Hash;
    struct NoEntropy;
    impl Entropy for NoEntropy {
        fn fill(&mut self, _: &mut [u8]) -> Option<()> {
            panic!("saved public result must not generate fresh private nonces")
        }
    }
    static HOST: AtomicU64 = AtomicU64::new(0);
    let mut cuts = vec![
        (Cut::FixedProposerComputed, 1),
        (Cut::FixedProposerSlotSynced, 1),
        (Cut::FixedProposerStaged, 1),
        (Cut::FixedProposerBound, 1),
        (Cut::FixedProposerSaved, 1),
        (Cut::FixedProposerOriginals, 1),
        (Cut::FixedProposerReleased, 1),
        (Cut::FixedProposerFragmentQueued, 1),
    ];
    if scheme == Scheme::Frost {
        cuts.push((Cut::FixedProposerFragmentQueued, 2));
    }
    if resumable {
        cuts.push((Cut::FixedProposerRecorded, 1));
    }
    if publication_async {
        cuts = vec![
            (Cut::FixedProposerOriginalsSlotSynced, 1),
            (Cut::FixedProposerOriginalsStored, 1),
            (Cut::FixedProposerOriginalsRecorded, 1),
            (Cut::FixedProposerOriginals, 1),
            (Cut::FixedProposerReleaseRecorded, 1),
            (Cut::FixedProposerReleased, 1),
            (Cut::FixedProposerFragmentQueued, 1),
        ];
        if scheme == Scheme::Frost {
            cuts.push((Cut::FixedProposerFragmentQueued, 2));
        }
    }
    if queue_async {
        cuts.clear();
        for cut in [
            Cut::FixedProposerQueueWritten,
            Cut::FixedProposerQueueCommitted,
            Cut::FixedProposerFragmentQueued,
        ] {
            cuts.push((cut, 1));
            if scheme == Scheme::Frost {
                cuts.push((cut, 2));
            }
        }
    }
    for (cut, hit) in cuts {
        let host = std::env::temp_dir().join(format!(
            "mdk-proposer-marker-{}-{}",
            std::process::id(),
            HOST.fetch_add(1, Ordering::Relaxed)
        ));
        nonce_marker::install_for_this_thread(std::sync::Arc::new(
            nonce_marker::TestFileMarker::new(host.clone()),
        ));
        let (mut rig, plan, layout, ledger) = prepared(scheme, "process");
        let txid = plan.txid().unwrap();
        let id = plan.id().unwrap();
        let root = layout.database.parent().unwrap();
        let before = ledger.fixed_proposer(id).unwrap();
        let auth = ledger.exact_authorization(&txid).unwrap().unwrap();
        let assignments = ledger.fixed_test_journal().fixed_acts.proposers.assigned;
        std::fs::write(root.join("crash-plan"), plan.encode().unwrap()).unwrap();
        drop(ledger);
        let output=std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact","motion::signing_context::tests::proposer_crash_tests::fixed_proposer_process_child","--nocapture"])
            .env("MDK_FIXED_PROPOSER_QUEUE_ASYNC",if queue_async {"1"}else{"0"})
            .env("MDK_FIXED_PROPOSER_ASYNC",if resumable {"1"}else{"0"})
            .env("MDK_FIXED_PROPOSER_PUBLICATION_ASYNC",if publication_async {"1"}else{"0"})
            .env("MDK_FIXED_PROPOSER_HOME",root).env("MDK_FIXED_PROPOSER_HOST",&host)
            .env("MDK_FIXED_PROPOSER_SCHEME",if scheme==Scheme::Frost {"frost"}else{"musig2"})
            .env("MDK_FIXED_PROPOSER_CUT",cut.name()).env("BITCOIN_MDK_ROUNDTABLE_CUT_HIT",hit.to_string()).output().unwrap();
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(
            output.status.signal(),
            Some(6),
            "{} #{hit}: {}",
            cut.name(),
            String::from_utf8_lossy(&output.stderr)
        );
        let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
        ledger.musig2_chain_checked(txid, true);
        let committed_before = ledger
            .owed()
            .unwrap()
            .into_iter()
            .map(|r| (r.event_id, r.event_json))
            .collect::<Vec<_>>();
        if queue_async {
            let expected_count = if cut == Cut::FixedProposerQueueWritten {
                hit - 1
            } else {
                hit
            };
            assert_eq!(committed_before.len(), expected_count);
            for n in 1..=expected_count {
                let expected = std::fs::read(root.join(format!("queue-expected-{n}"))).unwrap();
                let row = committed_before
                    .iter()
                    .find(|r| r.0.as_slice() == &expected[..32])
                    .unwrap();
                assert!(
                    row.1 == expected[64..],
                    "committed wrapper must survive process death exactly"
                );
                let count:u64=ledger.connection().query_row("SELECT count(*) FROM local_delivery_consumption WHERE event_id=?1 AND reserved_bytes>0",[row.0.as_slice()],|r|r.get(0)).unwrap();
                assert_eq!(count, 1);
            }
        }
        let after = ledger.fixed_proposer(id).unwrap();
        assert_eq!(
            ledger.fixed_read(&after.plan).unwrap(),
            plan.encode().unwrap()
        );
        assert_eq!(after.host_binding, before.host_binding);
        assert_eq!(
            ledger.fixed_test_journal().fixed_acts.proposers.assigned,
            assignments
        );
        let old_originals = after
            .originals
            .as_ref()
            .map(|r| ledger.fixed_read(r).unwrap())
            .or_else(|| {
                if !publication_async {
                    return None;
                }
                ledger
                    .fixed_publication_candidates(id)
                    .unwrap()
                    .into_iter()
                    .find_map(|(r, staged)| {
                        ledger.fixed_read_publication_candidate(&r, staged).ok()
                    })
            });
        if publication_async {
            assert!(
                old_originals.is_some(),
                "durable originals must survive before their reference"
            );
        }
        let (checked, seed) = if cut == Cut::FixedProposerComputed {
            // Nothing was durable or exposed. New random own nonces are safe,
            // while the peer allocations and human approval stay unchanged.
            (
                produce_test(
                    resumable,
                    &mut ledger,
                    &rig.context,
                    &plan,
                    rig.keys.secret(0),
                    &mut FixedEntropy(113),
                )
                .unwrap(),
                113,
            )
        } else {
            (
                produce_test(
                    resumable,
                    &mut ledger,
                    &rig.context,
                    &plan,
                    rig.keys.secret(1),
                    &mut NoEntropy,
                )
                .unwrap(),
                111,
            )
        };
        let expected = rig
            .context
            .propose(
                rig.proposal.clone(),
                rig.offers.clone(),
                rig.layout.clone(),
                rig.keys.secret(0),
                &mut FixedEntropy(seed),
            )
            .unwrap();
        assert_eq!(
            checked.manifest().encode().unwrap(),
            expected.manifest().encode().unwrap()
        );
        assert!(plan.matches(&checked));
        let peer1 = approve(&mut rig, &checked, 1);
        let peer2 = approve(&mut rig, &checked, 2);
        verify_final(
            &rig.context,
            &checked
                .aggregate(&[
                    checked.verify_approval(peer1, 1).unwrap(),
                    checked.verify_approval(peer2, 2).unwrap(),
                ])
                .unwrap()
                .unwrap(),
        );
        let stream = crate::crypto::stream::StreamKey::derive(
            crate::crypto::stream::Plane::Table,
            &[45; 32],
            &rig.context.profile.wallet,
        )
        .unwrap();
        if publication_async {
            use crate::socket::seams::StreamSigner;
            struct PublicOnly(bitcoin::secp256k1::XOnlyPublicKey);
            impl StreamSigner for PublicOnly {
                fn public(&self) -> bitcoin::secp256k1::XOnlyPublicKey {
                    self.0
                }
                fn sign(&self, _: &[u8; 32]) -> Option<[u8; 64]> {
                    panic!("recovery cannot reseal originals")
                }
            }
            persist_publication_test(
                &mut ledger,
                &checked,
                id,
                &stream,
                &PublicOnly(SealKey(rig.owners[0]).public()),
                1001,
                &mut NoEntropy,
            );
            assert_eq!(
                ledger
                    .fixed_read(
                        ledger
                            .fixed_proposer(id)
                            .unwrap()
                            .originals
                            .as_ref()
                            .unwrap()
                    )
                    .unwrap(),
                old_originals.as_ref().unwrap().clone()
            );
        }
        if queue_async {
            while let Some(input) = fixed_proposing::next_queue_input(
                &ledger,
                &checked,
                id,
                &stream,
                &SealKey(rig.owners[0]),
                &SealKey(scalar(503)),
                &[4; 32],
                1001,
                &mut FixedEntropy(114),
            )
            .unwrap()
            {
                queue_projection_test(&mut ledger, input, rig.context.profile.wallet);
            }
            let rows = ledger.owed().unwrap();
            for (event, body) in &committed_before {
                assert!(rows
                    .iter()
                    .any(|r| r.event_id == *event && r.event_json == *body));
            }
            assert_eq!(rows.len(), if scheme == Scheme::Frost { 2 } else { 1 });
        }
        loop {
            if queue_async {
                break;
            }
            let n = fixed_proposing::queue(
                &mut ledger,
                &checked,
                id,
                &stream,
                &SealKey(rig.owners[0]),
                &SealKey(scalar(503)),
                &[4; 32],
                1001,
                1,
                &mut FixedEntropy(114),
            )
            .unwrap();
            if n == 0 {
                break;
            }
        }
        let p = ledger.fixed_proposer(id).unwrap();
        let originals = ledger.fixed_read(p.originals.as_ref().unwrap()).unwrap();
        if let Some(old) = old_originals {
            assert_eq!(originals, old);
        }
        let mut fragments = Vec::new();
        for seal in fixed_proposing::decode_originals(&originals).unwrap() {
            let opened =
                crate::envelope::open::open_seal(&stream, &rig.context.profile.wallet, &seal)
                    .unwrap();
            let crate::envelope::payload::Payload::FixedSigning {
                unsigned_txid,
                body,
                ..
            } = opened.payload
            else {
                panic!("wrong publication")
            };
            assert_eq!(unsigned_txid.to_byte_array(), txid.to_byte_array());
            fragments.push(crate::motion::sign_protocol::Fragment::decode(&body).unwrap());
        }
        if scheme == Scheme::Frost {
            assert!(fragments.len() > 1);
        }
        assert_eq!(
            crate::motion::sign_protocol::Fragment::assemble(0, &fragments).unwrap(),
            checked.manifest().encode().unwrap()
        );
        assert_eq!(
            ledger.retained_artifacts(&txid).unwrap().len(),
            fragments.len()
        );
        assert_eq!(
            ledger
                .exact_authorization(&txid)
                .unwrap()
                .unwrap()
                .incarnation,
            auth.incarnation
        );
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
        let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
        assert_eq!(
            produce_test(
                resumable,
                &mut ledger,
                &rig.context,
                &plan,
                rig.keys.secret(1),
                &mut NoEntropy
            )
            .unwrap()
            .manifest()
            .encode()
            .unwrap(),
            checked.manifest().encode().unwrap()
        );
        assert_eq!(
            ledger.fixed_proposer(id).unwrap().allocations,
            before.allocations
        );
    }
}

#[test]
fn own_publication_recovery_process_death_keeps_originals_and_saved_approval() {
    use crate::table::{cut::Cut, nonce_marker};
    static HOST: AtomicU64 = AtomicU64::new(0);
    for scheme in [Scheme::Musig2, Scheme::Frost] {
        for waiting in [false, true] {
            let mut cuts = vec![
                Cut::FixedRecoveredManifest,
                Cut::FixedRecoveredOriginals,
                Cut::FixedProposerBound,
                Cut::FixedRecoveredRecord,
            ];
            if waiting {
                cuts.push(Cut::FixedRecoveredPlan);
            }
            for cut in cuts {
                let host = std::env::temp_dir().join(format!(
                    "mdk-public-recovery-host-{}-{}",
                    std::process::id(),
                    HOST.fetch_add(1, Ordering::Relaxed)
                ));
                nonce_marker::install_for_this_thread(std::sync::Arc::new(
                    nonce_marker::TestFileMarker::new(host.clone()),
                ));
                let (rig, plan, layout, ledger) =
                    proposer_fixture(scheme, "recovery-process", !waiting);
                let txid = plan.txid().unwrap();
                let id = plan.id().unwrap();
                let authority = ledger.exact_authorization(&txid).unwrap().unwrap();
                drop(ledger);
                let root = layout.database.parent().unwrap();
                let prefix = root.with_extension("restore-prefix");
                copy_directory(root, &prefix);
                let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
                ledger.musig2_chain_checked(txid, true);
                let checked = fixed_proposing::produce(
                    &mut ledger,
                    &rig.context,
                    &plan,
                    rig.keys.secret(0),
                    &mut FixedEntropy(111),
                )
                .unwrap();
                let stream = crate::crypto::stream::StreamKey::derive(
                    crate::crypto::stream::Plane::Table,
                    &[45; 32],
                    &rig.context.profile.wallet,
                )
                .unwrap();
                fixed_proposing::queue(
                    &mut ledger,
                    &checked,
                    id,
                    &stream,
                    &SealKey(rig.owners[0]),
                    &SealKey(scalar(503)),
                    &[4; 32],
                    1000,
                    8,
                    &mut FixedEntropy(112),
                )
                .unwrap();
                let original_bundle = ledger
                    .fixed_read(
                        ledger
                            .fixed_proposer(id)
                            .unwrap()
                            .originals
                            .as_ref()
                            .unwrap(),
                    )
                    .unwrap();
                let assignments = ledger.fixed_test_journal().fixed_acts.proposers.assigned;
                let body = checked.manifest().encode().unwrap();
                drop(ledger);
                std::fs::write(prefix.join("crash-plan"), plan.encode().unwrap()).unwrap();
                std::fs::write(prefix.join("recover-manifest"), &body).unwrap();
                std::fs::write(prefix.join("recover-originals"), &original_bundle).unwrap();
                let output=std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact","motion::signing_context::tests::proposer_crash_tests::fixed_proposer_process_child","--nocapture"])
                .env("MDK_FIXED_PROPOSER_HOME",&prefix).env("MDK_FIXED_PROPOSER_HOST",&host)
                .env("MDK_FIXED_PROPOSER_SCHEME",if scheme==Scheme::Frost {"frost"}else{"musig2"})
                .env("MDK_FIXED_PROPOSER_CUT",cut.name()).env("MDK_FIXED_PROPOSER_RECOVER","1").output().unwrap();
                use std::os::unix::process::ExitStatusExt;
                assert_eq!(
                    output.status.signal(),
                    Some(6),
                    "{scheme:?} {}: {}",
                    cut.name(),
                    String::from_utf8_lossy(&output.stderr)
                );
                let restored = StoreLayout::beside(&prefix, "member");
                let mut ledger = Ledger::open(&restored, &mut OsEntropy).unwrap();
                let originals = fixed_proposing::decode_originals(&original_bundle).unwrap();
                fixed_proposing::recover_originals(
                    &mut ledger,
                    &rig.context,
                    &plan,
                    &checked,
                    &stream,
                    &originals,
                )
                .unwrap();
                let p = ledger.fixed_proposer(id).unwrap();
                assert_eq!(
                    ledger.fixed_read(p.manifest.as_ref().unwrap()).unwrap(),
                    body
                );
                assert_eq!(
                    ledger.fixed_read(p.originals.as_ref().unwrap()).unwrap(),
                    original_bundle
                );
                assert_eq!(
                    ledger.fixed_test_journal().fixed_acts.proposers.assigned,
                    assignments
                );
                assert!(ledger.nonce_windows().unwrap().windows.is_empty());
                let recovered = ledger.exact_authorization(&txid).unwrap().unwrap();
                assert!(!recovered.recovered);
                assert_eq!(recovered.review_commitment, authority.review_commitment);
                assert_eq!(recovered.incarnation, authority.incarnation);
                ledger.checkpoint_journal_for_test().unwrap();
                drop(ledger);
                let mut ledger = Ledger::open(&restored, &mut OsEntropy).unwrap();
                let saved = fixed_proposing::saved(&ledger, &rig.context, &plan)
                    .unwrap()
                    .unwrap();
                ledger.musig2_chain_checked(txid, true);
                fixed_proposing::queue(
                    &mut ledger,
                    &saved,
                    id,
                    &stream,
                    &SealKey(rig.owners[0]),
                    &SealKey(scalar(503)),
                    &[4; 32],
                    1001,
                    8,
                    &mut FixedEntropy(113),
                )
                .unwrap();
                assert_eq!(
                    ledger.retained_artifacts(&txid).unwrap().len(),
                    originals.len()
                );
            }
        }
    }
}

#[test]
fn a_musig2_proposer_folder_prefix_cannot_publish_a_second_manifest() {
    prefix_restore(Scheme::Musig2);
}

#[test]
fn a_frost_proposer_folder_prefix_cannot_publish_a_second_manifest() {
    prefix_restore(Scheme::Frost);
}

#[test]
fn another_host_cannot_finish_an_old_proposer_preparation_but_saved_public_work_needs_no_marker() {
    use crate::table::nonce_marker::{self, MemoryMarker};
    struct NoEntropy;
    impl Entropy for NoEntropy {
        fn fill(&mut self, _: &mut [u8]) -> Option<()> {
            panic!("unexpected private nonce generation")
        }
    }
    for scheme in [Scheme::Musig2, Scheme::Frost] {
        let host = std::sync::Arc::new(MemoryMarker::default());
        nonce_marker::install_for_this_thread(host.clone());
        let (rig, plan, layout, mut ledger) = prepared(scheme, "host");
        let txid = plan.txid().unwrap();
        let id = plan.id().unwrap();
        let before = ledger.fixed_test_journal().fixed_acts;
        ledger.musig2_chain_checked(txid, true);
        nonce_marker::install_for_this_thread(std::sync::Arc::new(MemoryMarker::default()));
        assert!(fixed_proposing::produce(
            &mut ledger,
            &rig.context,
            &plan,
            rig.keys.secret(0),
            &mut NoEntropy
        )
        .is_err());
        assert_eq!(ledger.fixed_test_journal().fixed_acts, before);
        assert!(ledger.fixed_proposer(id).unwrap().manifest.is_none());
        nonce_marker::install_for_this_thread(host.clone());
        let signed = fixed_proposing::produce(
            &mut ledger,
            &rig.context,
            &plan,
            rig.keys.secret(0),
            &mut FixedEntropy(101),
        )
        .unwrap();
        let body = signed.manifest().encode().unwrap();
        drop(ledger);
        let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
        host.set_unavailable(true);
        let replay = fixed_proposing::produce(
            &mut ledger,
            &rig.context,
            &plan,
            rig.keys.secret(1),
            &mut NoEntropy,
        )
        .unwrap();
        assert_eq!(replay.manifest().encode().unwrap(), body);
        host.set_unavailable(false);
    }
}

fn prefix_restore(scheme: Scheme) {
    let (rig, plan, layout, ledger) = prepared(scheme, "prefix");
    let id = plan.id().unwrap();
    let txid = plan.txid().unwrap();
    let assignments = ledger.fixed_test_journal().fixed_acts.proposers.assigned;
    let consent = ledger.exact_authorization(&txid).unwrap().unwrap();
    let history = ledger.history_identity();
    // Snapshot the complete protected store, not only its reconstructable SQL.
    // The saved approval and public template exist; the signed manifest does not.
    drop(ledger);
    let source = layout.database.parent().unwrap();
    let prefix = source.with_extension("prefix");
    copy_directory(source, &prefix);
    let probe = StoreLayout::beside(&prefix, "member");
    crate::store::proposal_journal::JournalIndex::read(&probe.log, &history)
        .expect("copied journal");
    crate::store::signing_blobs::Blobs::open(&probe.signing, history, false)
        .expect("copied blob paths")
        .usage()
        .expect("copied blob contents");
    // Qualify the copied store before advancing the live one, so a malformed
    // fixture copy cannot masquerade as rollback detection.
    drop(
        Ledger::open(&StoreLayout::beside(&prefix, "member"), &mut OsEntropy)
            .expect("prefix must be a usable store before production"),
    );
    let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    ledger.musig2_chain_checked(txid, true);
    let first = fixed_proposing::produce(
        &mut ledger,
        &rig.context,
        &plan,
        rig.keys.secret(0),
        &mut FixedEntropy(101),
    )
    .unwrap();
    let stream = crate::crypto::stream::StreamKey::derive(
        crate::crypto::stream::Plane::Table,
        &[45; 32],
        &rig.context.profile.wallet,
    )
    .unwrap();
    fixed_proposing::queue(
        &mut ledger,
        &first,
        id,
        &stream,
        &SealKey(rig.owners[0]),
        &SealKey(scalar(503)),
        &[4; 32],
        1000,
        8,
        &mut FixedEntropy(102),
    )
    .unwrap();
    assert!(!ledger.owed().unwrap().is_empty());
    let first_bytes = first.manifest().encode().unwrap();
    let original_bundle = ledger
        .fixed_read(
            ledger
                .fixed_proposer(id)
                .unwrap()
                .originals
                .as_ref()
                .unwrap(),
        )
        .unwrap();
    let originals = fixed_proposing::decode_originals(&original_bundle).unwrap();
    drop(ledger);
    let restored = StoreLayout::beside(&prefix, "member");
    let mut ledger = Ledger::open(&restored, &mut OsEntropy).unwrap();
    ledger.musig2_chain_checked(txid, true);
    assert_eq!(ledger.exact_authorization(&txid).unwrap(), Some(consent));
    assert_eq!(
        ledger.fixed_test_journal().fixed_acts.proposers.assigned,
        assignments
    );
    match fixed_proposing::produce(
        &mut ledger,
        &rig.context,
        &plan,
        rig.keys.secret(0),
        &mut FixedEntropy(103),
    ) {
        Err(error) => {
            assert_eq!(
                error,
                crate::table::fixed_signing::Error::Window(
                    crate::table::nonce_windows::Error::Marker(
                        crate::table::nonce_marker::MarkerError::Refused
                    )
                )
            );
            assert!(
                ledger.owed().unwrap().is_empty(),
                "a rollback refusal cannot expose another root"
            );
        }
        Ok(second) => {
            assert!(second.manifest().encode().unwrap()==first_bytes,"the same approved template and assigned peer nonces must never yield a second published manifest after folder rollback");
            fixed_proposing::queue(
                &mut ledger,
                &second,
                id,
                &stream,
                &SealKey(rig.owners[0]),
                &SealKey(scalar(503)),
                &[4; 32],
                1001,
                8,
                &mut FixedEntropy(104),
            )
            .unwrap();
        }
    }
    let consent_before = ledger.exact_authorization(&txid).unwrap().unwrap();
    let assignments_before = ledger.fixed_test_journal().fixed_acts.proposers.assigned;
    let unsigned = rig
        .context
        .propose(
            rig.proposal.clone(),
            rig.offers.clone(),
            rig.layout.clone(),
            rig.keys.secret(0),
            &mut FixedEntropy(107),
        )
        .unwrap();
    assert!(
        fixed_proposing::recover_originals(
            &mut ledger,
            &rig.context,
            &plan,
            &unsigned,
            &stream,
            &originals
        )
        .is_err(),
        "valid original seals cannot authenticate a different signature vector"
    );
    if originals.len() > 1 {
        assert!(fixed_proposing::recover_originals(
            &mut ledger,
            &rig.context,
            &plan,
            &first,
            &stream,
            &originals[1..]
        )
        .is_err());
    }
    fixed_proposing::recover_originals(
        &mut ledger,
        &rig.context,
        &plan,
        &first,
        &stream,
        &originals,
    )
    .unwrap();
    let recovered = ledger.fixed_proposer(id).unwrap();
    assert_eq!(
        ledger
            .fixed_read(recovered.manifest.as_ref().unwrap())
            .unwrap(),
        first_bytes
    );
    assert_eq!(
        ledger
            .fixed_read(recovered.originals.as_ref().unwrap())
            .unwrap(),
        original_bundle
    );
    assert_eq!(
        ledger
            .exact_authorization(&txid)
            .unwrap()
            .unwrap()
            .review_commitment,
        consent_before.review_commitment
    );
    assert_eq!(
        ledger
            .exact_authorization(&txid)
            .unwrap()
            .unwrap()
            .incarnation,
        consent_before.incarnation
    );
    assert_eq!(
        ledger.fixed_test_journal().fixed_acts.proposers.assigned,
        assignments_before
    );
    ledger.checkpoint_journal_for_test().unwrap();
    drop(ledger);
    let mut ledger = Ledger::open(&restored, &mut OsEntropy).unwrap();
    let saved = fixed_proposing::saved(&ledger, &rig.context, &plan)
        .unwrap()
        .unwrap();
    assert_eq!(saved.manifest().encode().unwrap(), first_bytes);
    ledger.musig2_chain_checked(txid, true);
    fixed_proposing::queue(
        &mut ledger,
        &saved,
        id,
        &stream,
        &SealKey(rig.owners[0]),
        &SealKey(scalar(503)),
        &[4; 32],
        1002,
        8,
        &mut FixedEntropy(108),
    )
    .unwrap();
    assert_eq!(
        ledger.retained_artifacts(&txid).unwrap().len(),
        originals.len()
    );
}

#[path = "proposer_queue_tests.rs"]
mod queue_tests;
