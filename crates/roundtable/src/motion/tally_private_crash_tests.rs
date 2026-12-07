//! Actual native journal workers and crypto backends across abrupt process death.
//! Scripted relay/chain facts are fixture inputs, not live service qualification.
use super::*;
use crate::table::cut::Cut;
use std::{
    collections::BTreeSet,
    os::unix::process::ExitStatusExt,
    process::{Child, Command, ExitStatus, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

const CHILD: &str =
    "motion::signing_context::tests::tally_private_tests::crash_tests::tally_private_crash_child";

#[test]
fn tally_private_crash_child() {
    let Some(info) = std::env::var_os("TALLY_PRIVATE_CHILD_INFO") else {
        return;
    };
    let scheme = match std::env::var("TALLY_PRIVATE_CHILD_SCHEME")
        .unwrap()
        .as_str()
    {
        "musig2" => Scheme::Musig2,
        "frost" => Scheme::Frost,
        _ => panic!("unknown child scheme"),
    };
    let (n, t, _) = shape(scheme);
    let f = Fixture::new(scheme, n, t, 2);
    std::fs::write(info, f.layout.database.parent().unwrap().to_str().unwrap()).unwrap();
    // step drains the production prepare/dispatch/poll/adopt continuations;
    // entering and saving both run on the actual native journal worker.
    assert!(f.sign_components(100).unwrap().is_some());
    assert!(
        std::env::var_os(Cut::VARIABLE).is_none(),
        "requested cut was not reached"
    );
}

struct ChildGuard(Child);
impl ChildGuard {
    fn wait(&mut self) -> ExitStatus {
        let until = Instant::now() + Duration::from_secs(45);
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                return status;
            }
            assert!(Instant::now() < until, "private-signing child timed out");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}
impl Drop for ChildGuard {
    fn drop(&mut self) {
        // Also reap on assertion failure; a timed-out child cannot remain an owner.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn shape(scheme: Scheme) -> (u8, u8, usize) {
    match scheme {
        Scheme::Musig2 => (2, 2, 2),
        Scheme::Frost => (5, 3, 6),
    }
}
fn schemes() -> impl Iterator<Item = Scheme> {
    [Scheme::Musig2, Scheme::Frost]
        .into_iter()
}

fn schedule(scheme: Scheme, cut: Option<(Cut, usize)>) {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let scratch = std::env::temp_dir().join(format!(
        "tally-private-cut-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir(&scratch).unwrap();
    let info = scratch.join("store-root");
    let trace = scratch.join("public-entries");
    let log = scratch.join("child.log");
    // An Entering cut on the first component must leave a real, empty trace.
    std::fs::write(&trace, b"").unwrap();
    let output = std::fs::File::create(&log).unwrap();
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", CHILD, "--nocapture"])
        .env("TALLY_PRIVATE_CHILD_INFO", &info)
        .env(
            "TALLY_PRIVATE_CHILD_SCHEME",
            if scheme == Scheme::Frost {
                "frost"
            } else {
                "musig2"
            },
        )
        .env("TALLY_PRIVATE_ENTRY_LOG", &trace)
        .env_remove(Cut::VARIABLE)
        .env_remove("BITCOIN_MDK_ROUNDTABLE_CUT_HIT")
        .stdout(Stdio::from(output.try_clone().unwrap()))
        .stderr(Stdio::from(output));
    if let Some((cut, occurrence)) = cut {
        command
            .env(Cut::VARIABLE, cut.name())
            .env("BITCOIN_MDK_ROUNDTABLE_CUT_HIT", occurrence.to_string());
    }
    let mut child = ChildGuard(command.spawn().unwrap());
    let status = child.wait();
    if cut.is_some() {
        assert_eq!(
            status.signal(),
            Some(9),
            "{scheme:?} {cut:?}; child log: {}",
            log.display()
        );
    } else {
        assert!(
            status.success(),
            "{scheme:?} healthy; child log: {}",
            log.display()
        );
    }
    drop(child); // Confirm termination before opening the child's store.
    let (n, t, components) = shape(scheme);
    let (entered, calls, saved) = match cut {
        Some((Cut::TallyPrivateEntered, hit)) => (hit, hit - 1, hit - 1),
        Some((Cut::TallyPrivateComputed, hit)) => (hit, hit, hit - 1),
        Some((Cut::TallyPrivateSaved, hit)) => (hit, hit, hit),
        None => (components, components, components),
        _ => unreachable!("only private cuts"),
    };
    let trace_bytes = std::fs::read(&trace).unwrap();
    let trace_text = std::str::from_utf8(&trace_bytes).unwrap();
    let entries = trace_text
        .lines()
        .filter(|line| line.starts_with("1:"))
        .collect::<Vec<_>>();
    assert_eq!(entries.len(), calls);
    // These are the actual serialized public nonces observed immediately before
    // the cryptographic backend, not ordinal counters or reconstructed IDs.
    assert_eq!(
        entries.iter().copied().collect::<BTreeSet<_>>().len(),
        calls
    );
    let root = std::path::PathBuf::from(std::fs::read_to_string(&info).unwrap());
    let layout = StoreLayout::beside(&root, "member");
    let capture = private_entry_observer::Capture::start();
    let mut original_state = None;
    let mut original_approval = None;
    for _ in 0..2 {
        let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
        let index = ledger.fixed_test_journal();
        let acts = index
            .fixed_acts
            .acts
            .values()
            .filter(|act| act.tally_profile)
            .collect::<Vec<_>>();
        assert_eq!(acts.len(), 1);
        let act = acts[0];
        let state = act.tally.as_ref().unwrap();
        assert_eq!(state.components.len(), components);
        assert_eq!(state.saved.len(), saved);
        assert_eq!(usize::from(state.entered), entered);
        assert!(state.valid(&act.plan));
        if let Some(original) = &original_state {
            assert_eq!(state, original);
        } else {
            original_state = Some(state.clone());
        }
        let rig = fixture(scheme, n, t, 0, 2);
        let policy = super::super::tally_supply_tests::policy(&rig);
        let manifest = Manifest::decode(&ledger.fixed_read(&act.manifest).unwrap()).unwrap();
        let checked = rig.context.check_tally(manifest, 0, &policy).unwrap();
        let groups = own_groups(&checked, 1);
        let evidence = ledger.fixed_read(&act.evidence).unwrap();
        for _ in 0..3 {
            let recovered =
                tally_signing::recover_complete(&mut ledger, &checked, 1, &groups).unwrap();
            assert_eq!(recovered.is_some(), saved == components);
            if let Some(recovered) = recovered {
                let bytes = ledger
                    .fixed_read(recovered.result.as_ref().unwrap())
                    .unwrap();
                if let Some(original) = &original_approval {
                    assert_eq!(&bytes, original);
                } else {
                    original_approval = Some(bytes);
                }
                // Re-inspection verifies the stored approval cryptographically.
                assert!(matches!(
                    tally_signing::inspect_complete(&ledger, &checked, 1, &groups).unwrap(),
                    tally_signing::Recovery::Ready(_)
                ));
            }
            // Use the exact original evidence, rather than malformed substitute
            // bytes that could refuse for an unrelated identity mismatch.
            assert!(ledger
                .tally_bind_private(&checked, 1, &groups, &evidence, state.clone())
                .is_err());
            assert_eq!(
                ledger
                    .fixed_act(act.plan.id().unwrap())
                    .unwrap()
                    .tally
                    .as_ref(),
                Some(state)
            );
            assert!(capture.entries().is_empty());
        }
        assert!(ledger.checkpoint_journal_for_test().unwrap());
        assert_eq!(
            ledger
                .connection()
                .query_row("PRAGMA integrity_check", [], |row| row.get::<_, String>(0))
                .unwrap(),
            "ok"
        );
    }
    assert_eq!(std::fs::read(&trace).unwrap(), trace_bytes);
    assert!(capture.entries().is_empty());
    eprintln!("private recovery: {scheme:?} {cut:?}, entered={entered}, calls={calls}, saved={saved}, cold_reopens=2, recovery_queries=6");
    std::fs::remove_dir_all(root).unwrap();
    std::fs::remove_dir_all(scratch).unwrap();
}

#[test]
fn tally_private_process_death_after_every_entering_keeps_actual_resources_spent() {
    for scheme in schemes() {
        for hit in 1..=shape(scheme).2 {
            schedule(scheme, Some((Cut::TallyPrivateEntered, hit)));
        }
    }
}

#[test]
fn tally_private_process_death_recovers_only_complete_vectors_at_every_component() {
    for scheme in schemes() {
        schedule(scheme, None);
        for cut in [Cut::TallyPrivateComputed, Cut::TallyPrivateSaved] {
            for hit in 1..=shape(scheme).2 {
                schedule(scheme, Some((cut, hit)));
            }
        }
    }
}
