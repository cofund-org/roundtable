use super::*;
use crate::store::orderings::nonce_domain_read::Reader;
use crate::table::member::TallyRetirementStatus;

fn held(
    musig: bool,
    stage: u8,
) -> (
    ApprovalFixture,
    [u8; 32],
    std::sync::mpsc::SyncSender<()>,
    crate::motion::signing_context::Checked,
) {
    let mut f = approval_fixture_mode(musig, None);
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
        .collect::<Vec<_>>();
    let id = checked.plan(1, &groups).unwrap().id().unwrap();
    let review = f.members[1].review_motion(&f.wallet, &f.txid).unwrap();
    f.members[1]
        .commit_approval(&f.wallet, &Chain, &review, f.now)
        .unwrap();
    let (reader, observed, release) = Reader::gated();
    f.members[1].tally_test_material_reader(id, stage, reader);
    let end = Instant::now() + Duration::from_secs(30);
    loop {
        let m = &mut f.members[1];
        if m.poll_tally_storage_completion().unwrap() {
            f.now += 1;
            f.history
                .lock()
                .unwrap()
                .time
                .store(f.now, Ordering::Relaxed);
            sample(m, 150);
            m.ledger.musig2_chain_checked(f.txid, true);
            if m.tally_prepare_approval(&review, &checked, &groups, f.now)
                .unwrap()
                .is_some()
            {
                assert!(m
                    .tally_approval(&checked, &groups, f.now)
                    .unwrap()
                    .is_none());
            }
        }
        if observed.try_recv().is_ok() {
            break;
        }
        assert!(Instant::now() < end, "read stage {stage} did not arrive");
        std::thread::sleep(Duration::from_millis(1));
    }
    (f, id, release, checked)
}

#[test]
fn tally_domain_read_member_requests_chain_before_preparation_both_schemes() {
    for musig in [false, true] {
        let (mut f, id, release, checked) = held(musig, 0);
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        release.send(()).unwrap();
        let m = &mut f.members[1];
        drain_storage(m).unwrap();
        let before = m.ledger.fixed_act_lookup(id).unwrap();
        assert!(before.as_ref().is_none_or(|a| a.tally.is_none()));
        assert!(
            m.tally_chain_refresh_needed().unwrap(),
            "the completed domain read must request a new sample before capturing a vector"
        );
        let groups = checked
            .manifest()
            .groups
            .iter()
            .filter(|g| g.mask & 2 != 0)
            .map(|g| g.mask)
            .collect::<Vec<_>>();
        for _ in 0..5 {
            assert!(m
                .tally_approval(&checked, &groups, f.now)
                .unwrap()
                .is_none());
            assert!(!m.storage_pending());
            assert_eq!(m.ledger.fixed_act_lookup(id).unwrap(), before);
        }
        // The original domain observation survives the wait. Only now may a
        // vector capture this new sample; no bound vector is being renewed.
        sample(m, 150);
        assert!(m
            .tally_approval(&checked, &groups, f.now)
            .unwrap()
            .is_none());
        assert!(m.tally_test_preparation_pending());
        assert!(capture.entries().is_empty());
        drain_storage(m).unwrap();
        assert_eq!(m.ledger.fixed_act_lookup(id).unwrap(), before);
    }
}

#[test]
fn tally_domain_read_member_holds_each_stage_and_retirement_cannot_sign_both_schemes() {
    for musig in [false, true] {
        for stage in 0..4 {
            let (mut f, id, release, _checked) = held(musig, stage);
            let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
            let sent = f.history.lock().unwrap().events.clone();
            let before = f.members[1].ledger.fixed_act_lookup(id).unwrap();
            for _ in 0..5 {
                assert_eq!(f.members[1].tally_storage_completion_ready(), Some(false));
                assert!(!f.members[1].poll_tally_storage_completion().unwrap());
                assert!(f.members[1].snapshot_at(f.now).storage_pending);
                assert!(
                    f.members[1]
                        .drive_once_until(
                            &f.wallet,
                            &At,
                            f.now,
                            crate::elapsed::Deadline::expired()
                        )
                        .unwrap()
                        .cooperative_yield
                );
            }
            let mut retired = f.members.remove(1).retire_tally_completion().unwrap();
            assert_eq!(retired.poll(), TallyRetirementStatus::Pending);
            assert!(matches!(
                Ledger::open(&f.layouts[1], &mut OsEntropy),
                Err(crate::store::open::OpenRefusal::AlreadyLeased)
            ));
            release.send(()).unwrap();
            assert_eq!(
                drain_retirement(&mut retired),
                TallyRetirementStatus::Released
            );
            assert!(!retired.has_public_result());
            let reopened = Ledger::open(&f.layouts[1], &mut OsEntropy).unwrap();
            assert_eq!(reopened.fixed_act_lookup(id).unwrap(), before);
            assert!(capture.entries().is_empty());
            assert_eq!(f.history.lock().unwrap().events, sent);
        }
    }
}

#[test]
fn tally_domain_read_member_healthy_observation_only_resumes_original_signer_both_schemes() {
    healthy_observation(false);
}

#[test]
fn tally_domain_read_member_unchanged_chain_projection_keeps_original_signer_both_schemes() {
    healthy_observation(true);
}

fn healthy_observation(project_chain: bool) {
    for musig in [false, true] {
        let (mut f, id, release, checked) = held(musig, 3);
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let groups = checked
            .manifest()
            .groups
            .iter()
            .filter(|g| g.mask & 2 != 0)
            .map(|g| g.mask)
            .collect::<Vec<_>>();
        let before = f.members[1].ledger.fixed_act(id).unwrap();
        release.send(()).unwrap();
        drain_storage(&mut f.members[1]).unwrap();
        let inputs = f.members[1]
            .review_motion(&f.wallet, &f.txid)
            .unwrap()
            .inputs()
            .to_vec();
        assert!(capture.entries().is_empty());
        assert_eq!(f.members[1].ledger.fixed_act(id).unwrap(), before);
        // Exercise an actual missing-sample wait. A still-current sample need
        // not be discarded solely because the domain read yielded.
        f.members[1].clear_tally_chain();
        assert!(f.members[1].tally_chain_refresh_needed().unwrap());
        for _ in 0..5 {
            assert!(f.members[1]
                .tally_approval(&checked, &groups, f.now)
                .unwrap()
                .is_none());
            assert!(!f.members[1].storage_pending());
            assert_eq!(f.members[1].ledger.fixed_act(id).unwrap(), before);
            assert!(capture.entries().is_empty());
        }
        let mut completed = false;
        for _ in 0..80 {
            drain_storage(&mut f.members[1]).unwrap();
            if project_chain {
                // The native chain worker projects these facts while the
                // original domain read/Entered receipt awaits a fresh sample.
                f.members[1]
                    .observe_proposal_chain(&f.txid, &inputs, &Chain)
                    .unwrap();
            }
            sample(&mut f.members[1], 150);
            if f.members[1]
                .tally_approval(&checked, &groups, f.now)
                .unwrap()
                .is_some()
            {
                completed = true;
                break;
            }
        }
        assert!(completed);
        assert_eq!(
            capture.entries().len(),
            before.tally.as_ref().unwrap().components.len()
        );
        let after = f.members[1].ledger.fixed_act(id).unwrap();
        assert_eq!(after.plan, before.plan);
        assert!(after.result.is_some());
        let original = before.tally.as_ref().unwrap();
        let completed = after.tally.as_ref().unwrap();
        assert!(completed.complete());
        assert_eq!(
            (completed.runtime, completed.attempt, completed.confirmed),
            (original.runtime, original.attempt, original.confirmed)
        );
        assert_eq!(completed.bindings, original.bindings);
        assert!(f.members[1]
            .tally_approval(&checked, &groups, f.now)
            .unwrap()
            .is_some());
        assert_eq!(capture.entries().len(), original.components.len());
        assert_eq!(f.members[1].ledger.fixed_act(id).unwrap(), after);
    }
}

#[test]
fn tally_domain_read_member_current_sample_cannot_restore_private_authority_both_schemes() {
    for musig in [false, true] {
        for fault in ["height", "transport", "chain"] {
            let (mut f, id, release, checked) = held(musig, 3);
            let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
            release.send(()).unwrap();
            let m = &mut f.members[1];
            drain_storage(m).unwrap();
            let before = m.ledger.fixed_act(id).unwrap();
            let header = before.tally.as_ref().unwrap().bindings[0].header;
            let expiry = m.ledger.tally_supply().unwrap().windows[&header]
                .decoded()
                .unwrap()
                .header
                .expires_height;
            sample(m, if fault == "height" { expiry } else { 150 });
            if fault == "transport" {
                m.set_transport_authority(Authority::adopted());
            }
            if fault == "chain" {
                m.ledger.musig2_chain_checked(f.txid, false);
            }
            let groups = checked
                .manifest()
                .groups
                .iter()
                .filter(|g| g.mask & 2 != 0)
                .map(|g| g.mask)
                .collect::<Vec<_>>();
            assert!(
                m.tally_approval(&checked, &groups, f.now).is_err(),
                "{fault}"
            );
            assert!(capture.entries().is_empty(), "{fault}");
            assert_eq!(m.ledger.fixed_act(id).unwrap(), before, "{fault}");
            // Even a later healthy observation cannot recreate the consumed or
            // revoked continuation. The protected Entering fact stays burned.
            let mut refused = false;
            for _ in 0..4 {
                sample(m, 150);
                m.ledger.musig2_chain_checked(f.txid, true);
                match m.tally_approval(&checked, &groups, f.now) {
                    Err(_) => refused = true,
                    Ok(result) => assert!(result.is_none(), "{fault}"),
                }
                // The stopped phase may first yield for its ordinary domain
                // read. Completion still cannot recreate entry or a signature.
                drain_storage(m).unwrap();
                assert!(capture.entries().is_empty(), "{fault}");
                assert_eq!(m.ledger.fixed_act(id).unwrap(), before, "{fault}");
                if refused {
                    break;
                }
            }
            assert!(refused, "{fault}");
        }
    }
}

#[test]
fn tally_domain_read_member_changed_store_refuses_without_private_entry_both_schemes() {
    for musig in [false, true] {
        let (mut f, id, release, _checked) = held(musig, 3);
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let before = f.members[1].ledger.fixed_act(id).unwrap();
        f.members[1].ledger.connection().execute_batch("CREATE TABLE domain_read_probe (v INTEGER); INSERT INTO domain_read_probe VALUES (1)").unwrap();
        release.send(()).unwrap();
        assert!(drain_storage(&mut f.members[1]).is_err());
        assert!(!f.members[1].tally_test_signing_pending());
        assert_eq!(f.members[1].ledger.fixed_act(id).unwrap(), before);
        assert!(capture.entries().is_empty());
    }
}

#[test]
fn tally_domain_read_member_checks_actual_custody_after_the_wait_both_schemes() {
    for musig in [false, true] {
        let (mut f, id, release, checked) = held(musig, 3);
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let groups = checked
            .manifest()
            .groups
            .iter()
            .filter(|g| g.mask & 2 != 0)
            .map(|g| g.mask)
            .collect::<Vec<_>>();
        let before = f.members[1].ledger.fixed_act(id).unwrap();
        release.send(()).unwrap();
        drain_storage(&mut f.members[1]).unwrap();
        sample(&mut f.members[1], 150);
        // Fault injection on the original owner, after observing ciphertext.
        // A matching protected domain ID must never stand in for this key.
        f.members[1].seal.secret = bitcoin::secp256k1::SecretKey::from_slice(&[7; 32]).unwrap();
        assert!(f.members[1]
            .tally_approval(&checked, &groups, f.now)
            .is_err());
        assert!(capture.entries().is_empty());
        assert_eq!(f.members[1].ledger.fixed_act(id).unwrap(), before);
    }
}

/// An unchanged chain-refresh prelude preserves the original current read.
#[test]
fn tally_domain_read_chain_refresh_prelude_preserves_current_read_both_schemes() {
    for musig in [false, true] {
        let (mut f, id, release, checked) = held(musig, 3);
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        release.send(()).unwrap();
        let m = &mut f.members[1];
        drain_storage(m).unwrap();
        let before = m.ledger.fixed_act(id).unwrap();
        let inputs = m
            .review_motion(&f.wallet, &f.txid)
            .unwrap()
            .inputs()
            .to_vec();
        let mut changed = Vec::new();
        macro_rules! probe {
            ($name:literal, $work:expr) => {{
                let read = m.ledger.signing_read(&f.txid).unwrap();
                let barriers = m.ledger.barriers().count();
                $work.unwrap();
                let current = read.current(&m.ledger).is_ok();
                let after = m.ledger.barriers().count();
                eprintln!("Domain refresh prelude: musig={musig} step={} current={current} barriers_before={barriers} barriers_after={after}", $name);
                if !current { changed.push($name); }
                assert!(capture.entries().is_empty());
                assert_eq!(m.ledger.fixed_act(id).unwrap(), before);
            }};
        }
        probe!("wal", m.ledger.maintain_wal());
        probe!("settlement", m.ledger.maintain_settlement());
        probe!("journal", m.ledger.maintain_journal());
        probe!("admission-credit", m.ledger.maintain_admission_credit(32));
        probe!("local-sql", m.ledger.maintain_local_action_sql(32));
        probe!(
            "retire-publications",
            m.ledger.retire_proposal_publications(f.now, 64)
        );
        probe!(
            "chain-observation",
            m.observe_proposal_chain(&f.txid, &inputs, &Chain)
        );
        probe!("public-inbox", m.fixed_progress_inbox(&f.wallet, f.now));
        eprintln!("Domain refresh prelude changed: musig={musig} steps={changed:?} original={:?} checked={:?}", before.plan.id().unwrap(), checked.id());
        assert!(
            changed.is_empty(),
            "unchanged prelude invalidated the original read"
        );
    }
}

#[test]
fn tally_domain_read_driver_waits_for_chain_without_inbound_mutation_both_schemes() {
    for musig in [false, true] {
        let (mut f, id, release, checked) = held(musig, 3);
        release.send(()).unwrap();
        let m = &mut f.members[1];
        drain_storage(m).unwrap();
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let act = m.ledger.fixed_act(id).unwrap();
        let auth = m.ledger.exact_authorization(&f.txid).unwrap();
        let windows = m.ledger.nonce_windows().unwrap();
        let read = m.ledger.signing_read(&f.txid).unwrap();
        m.ledger.musig2_chain_checked(f.txid, false);
        sample(m, 150);
        assert!(m.tally_local_continuation_ready());
        for _ in 0..3 {
            let drive = m
                .drive_once_until(
                    &f.wallet,
                    &At,
                    f.now,
                    crate::elapsed::Deadline::after(Duration::from_secs(1)).unwrap(),
                )
                .unwrap();
            assert!(drive.cooperative_yield);
            assert_eq!((drive.arrivals, drive.published), (0, 0));
            assert!(
                !m.storage_pending(),
                "waiting for chain must not queue inbound storage"
            );
            assert!(
                read.current(&m.ledger).is_ok(),
                "same original read must remain current"
            );
            assert_eq!(m.ledger.fixed_act(id).unwrap(), act);
            assert_eq!(m.ledger.exact_authorization(&f.txid).unwrap(), auth);
            assert_eq!(m.ledger.nonce_windows().unwrap(), windows);
            assert!(capture.entries().is_empty());
        }
        m.ledger.musig2_chain_checked(f.txid, true);
        sample(m, 150);
        // This helper consumes the already-held observation. It does not replace
        // that observation, Entered receipt, plan, approval or confirmation.
        m.tally_test_compute_save(&checked).unwrap();
        drain_storage(m).unwrap();
        let after = m.ledger.fixed_act(id).unwrap();
        assert_eq!(after.plan, act.plan);
        assert_eq!(after.tally.as_ref().unwrap().entered, 1);
        assert_eq!(after.tally.as_ref().unwrap().saved.len(), 1);
        assert_eq!(capture.entries().len(), 1);
    }
}

#[test]
fn tally_domain_read_retained_sample_computes_once_without_reacquisition_both_schemes() {
    for musig in [false, true] {
        let (mut f, id, release, checked) = held(musig, 3);
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let m = &mut f.members[1];
        let original_view = m.tally.as_ref().unwrap().view.clone();
        let before = m.ledger.fixed_act(id).unwrap();
        release.send(()).unwrap();
        drain_storage(m).unwrap();
        let original_view = original_view.expect("Compute read discarded the current sample");
        let sample_id = original_view.test_timing().0;
        assert!(original_view.tip().is_ok());
        assert!(!m.tally_chain_refresh_needed().unwrap());
        assert!(capture.entries().is_empty());
        let groups = checked
            .manifest()
            .groups
            .iter()
            .filter(|g| g.mask & 2 != 0)
            .map(|g| g.mask)
            .collect::<Vec<_>>();
        assert!(m
            .tally_approval(&checked, &groups, f.now)
            .unwrap()
            .is_none());
        drain_storage(m).unwrap();
        assert_eq!(capture.entries().len(), 1);
        let after = m.ledger.fixed_act(id).unwrap();
        assert_eq!(after.plan, before.plan);
        let a = after.tally.as_ref().unwrap();
        let b = before.tally.as_ref().unwrap();
        assert_eq!(
            (a.runtime, a.attempt, a.confirmed),
            (b.runtime, b.attempt, b.confirmed)
        );
        assert_eq!(a.bindings, b.bindings);
        assert_eq!(a.entered, b.entered);
        assert_eq!(a.saved.len(), b.saved.len() + 1);
        assert_eq!(
            m.tally
                .as_ref()
                .unwrap()
                .view
                .as_ref()
                .unwrap()
                .test_timing()
                .0,
            sample_id
        );
        assert!(original_view.tip().is_ok());
    }
}

#[test]
fn tally_domain_read_retained_sample_expiry_or_revocation_waits_before_compute_both_schemes() {
    retained_sample_waits_before_compute(SampleTiming::Expired);
    retained_sample_waits_before_compute(SampleTiming::Revoked);
}

#[test]
fn tally_domain_read_nearly_expired_sample_waits_before_compute_both_schemes() {
    retained_sample_waits_before_compute(SampleTiming::NearlyExpired);
}

#[derive(Clone, Copy)]
enum SampleTiming {
    Expired,
    Revoked,
    NearlyExpired,
}

fn retained_sample_waits_before_compute(timing: SampleTiming) {
    use crate::table::tally_chain::Reader as ChainReaderTrait;
    use std::sync::atomic::AtomicBool;
    struct Valid(Arc<AtomicBool>);
    impl tally_chain::Validity for Valid {
        fn is_current(&self) -> bool {
            self.0.load(Ordering::Acquire)
        }
    }
    struct Guarded {
        clock: crate::runtime::SharedClock,
        valid: Arc<AtomicBool>,
    }
    impl ChainReaderTrait for Guarded {
        fn network(&self) -> crate::Network {
            crate::Network::Regtest
        }
        fn clock(&self) -> Option<crate::runtime::SharedClock> {
            Some(self.clock.clone())
        }
        fn validity(&self) -> Option<Arc<dyn tally_chain::Validity>> {
            Some(Arc::new(Valid(self.valid.clone())))
        }
        fn tip(&mut self) -> Result<Tip, tally_chain::Error> {
            ChainReader(150).tip()
        }
        fn block_hash(&mut self, h: u32) -> Result<bitcoin::BlockHash, tally_chain::Error> {
            ChainReader(150).block_hash(h)
        }
    }
    for musig in [false, true] {
        let (mut f, id, release, checked) = held(musig, 3);
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let m = &mut f.members[1];
        release.send(()).unwrap();
        drain_storage(m).unwrap();
        let clock = crate::runtime::SharedClock::new().unwrap();
        if matches!(timing, SampleTiming::NearlyExpired) {
            clock.freeze_for_test();
        }
        let valid = Arc::new(AtomicBool::new(true));
        let heights = m.tally_chain_heights().unwrap().unwrap();
        let view = View::acquire(
            &mut Guarded {
                clock: clock.clone(),
                valid: valid.clone(),
            },
            &crate::Network::Regtest.negotiation_chain(),
            &heights,
            crate::elapsed::Deadline::after(Duration::from_secs(2)).unwrap(),
        )
        .unwrap();
        let original = view.clone();
        m.observe_tally_chain(view).unwrap();
        // Keep the real original observation and gates. A frozen test clock
        // makes the still-fresh boundary deterministic without sleeping or
        // replacing the host's original acquisition deadline.
        match timing {
            SampleTiming::Revoked => valid.store(false, Ordering::Release),
            SampleTiming::Expired => clock.advance_for_test(Duration::from_secs(3)),
            SampleTiming::NearlyExpired => {
                // Acquisition I/O has its own two-second bound above. The
                // observation's age is measured from acquisition start and
                // expires at MAX_AGE, independently of that request timeout.
                clock.advance_for_test(tally_chain::MAX_AGE - Duration::from_millis(50));
            }
        }
        let still_fresh = matches!(timing, SampleTiming::NearlyExpired);
        assert_eq!(original.tip().is_ok(), still_fresh);
        let before = m.ledger.fixed_act(id).unwrap();
        let groups = checked
            .manifest()
            .groups
            .iter()
            .filter(|g| g.mask & 2 != 0)
            .map(|g| g.mask)
            .collect::<Vec<_>>();
        for _ in 0..5 {
            assert!(m
                .tally_approval(&checked, &groups, f.now)
                .unwrap()
                .is_none());
            assert!(
                capture.entries().is_empty(),
                "refresh must precede consuming the original private attempt"
            );
            assert!(!m.storage_pending());
            assert!(m.tally_chain_refresh_needed().unwrap());
            assert_eq!(m.ledger.fixed_act(id).unwrap(), before);
            assert_eq!(
                original.tip().is_ok(),
                still_fresh,
                "old sample must never be renewed"
            );
        }
        sample(m, 150);
        assert_ne!(
            m.tally
                .as_ref()
                .unwrap()
                .view
                .as_ref()
                .unwrap()
                .test_timing()
                .0,
            original.test_timing().0
        );
        assert!(m
            .tally_approval(&checked, &groups, f.now)
            .unwrap()
            .is_none());
        drain_storage(m).unwrap();
        let after = m.ledger.fixed_act(id).unwrap();
        let a = after.tally.as_ref().unwrap();
        let b = before.tally.as_ref().unwrap();
        assert_eq!(after.plan, before.plan);
        assert_eq!(
            (a.runtime, a.attempt, a.confirmed),
            (b.runtime, b.attempt, b.confirmed)
        );
        assert_eq!(a.bindings, b.bindings);
        assert_eq!(a.entered, b.entered);
        assert_eq!(a.saved.len(), b.saved.len() + 1);
        assert_eq!(capture.entries().len(), 1);
        assert_eq!(original.tip().is_ok(), still_fresh);
    }
}
