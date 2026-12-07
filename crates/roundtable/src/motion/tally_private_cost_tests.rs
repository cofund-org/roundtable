//! Actual unique-nonce private work at supported maximum shapes. Fixture waits
//! are excluded from the backend span and reported separately from compute.
use super::*;
use crate::store::orderings::journal_worker;
use std::{
    task::Poll,
    time::{Duration, Instant},
};

fn complete<T>(mut poll: impl FnMut() -> Poll<Result<T, tally_signing::Error>>) -> T {
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        match poll() {
            Poll::Ready(value) => return value.unwrap(),
            Poll::Pending => {
                assert!(Instant::now() < until);
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
}

fn measure(scheme: Scheme) {
    assert!(
        std::env::var_os("TALLY_PRIVATE_ENTRY_LOG").is_none(),
        "crash logging distorts measurements"
    );
    let (n, threshold, visits, count, profile) = if scheme == Scheme::Frost {
        (5, 3, 2, 96, "frost-3of5")
    } else {
        (20, 20, 4, 32, "musig2-20of20")
    };
    let mut used = BTreeSet::new();
    let mut measured = 0;
    for visit in 0..visits {
        let f = Fixture::new_with_fresh_supply(scheme, n, threshold, 32, true);
        let root = f.layout.database.parent().unwrap().to_path_buf();
        {
            let (_writer, mut private) = f.confirmed_private().unwrap();
            let id = f
                .checked
                .plan(1, &own_groups(&f.checked, 1))
                .unwrap()
                .id()
                .unwrap();
            let act = f.ledger.borrow().fixed_act(id).unwrap();
            let state = act.tally.as_ref().unwrap();
            assert_eq!(state.components.len(), count);
            eprintln!("Private unit fixture: profile={profile} visit={visit} inputs={} members={} threshold={} groups={} components={}", f.checked.profile().inputs, f.checked.profile().owners.len(), f.checked.profile().threshold, f.checked.manifest().groups.len(), state.components.len());
            let domain = f.domain();
            let source = factory(&f.rig, 1);
            let capture = private_entry_observer::Capture::start();
            let mut compute_times = Vec::new();
            let mut expected = Vec::new();
            for ordinal in 0..count {
                let component = state.components[ordinal];
                let offer = f
                    .checked
                    .tally_component_offer(&act.plan, state, ordinal as u8)
                    .unwrap();
                let entry = (1, offer.pairs[usize::from(component.index)]);
                // Refuse duplicate public resources BEFORE durable entry or scalar invocation.
                assert!(
                    used.insert(entry),
                    "measurement would reuse a private nonce"
                );
                expected.push(entry);
                f.ledger
                    .borrow()
                    .musig2_chain_checked(f.checked.manifest.proposal.txid().unwrap(), true);
                let mut entering = private
                    .prepare_enter(
                        &mut f.ledger.borrow_mut(),
                        &f.checked,
                        &chain_view(100, &[100]),
                    )
                    .unwrap()
                    .dispatch(journal_worker::Reservation::new().unwrap());
                let (written, lane) = complete(|| entering.poll());
                let entered = private
                    .complete_enter(&mut f.ledger.borrow_mut(), written)
                    .unwrap();
                let view = chain_view(100, &[100]);
                let start = Instant::now();
                let computed = private
                    .compute(
                        &f.ledger.borrow(),
                        &f.checked,
                        Signer {
                            source: &source,
                            domain: &domain,
                        },
                        &view,
                        entered,
                    )
                    .unwrap();
                compute_times.push(start.elapsed().as_micros());
                assert_eq!(capture.entries().len(), ordinal + 1);
                let mut saving = private
                    .prepare_save(&mut f.ledger.borrow_mut(), computed)
                    .unwrap()
                    .dispatch(lane);
                let (written, _lane) = complete(|| saving.poll());
                let fact = written
                    .complete(&mut f.ledger.borrow_mut())
                    .unwrap_or_else(|_| panic!("component save"));
                assert_eq!(
                    private
                        .accept_saved_component(&mut f.ledger.borrow_mut(), fact)
                        .unwrap(),
                    ordinal + 1 == count
                );
            }
            assert_eq!(capture.entries(), expected);
            let times = capture.timings();
            assert_eq!(times.len(), count);
            assert_eq!(times.iter().map(|t| t.entry).collect::<Vec<_>>(), expected);
            assert!(f
                .ledger
                .borrow()
                .fixed_act(id)
                .unwrap()
                .tally
                .unwrap()
                .complete());
            // Reporting happens only after all original private components are saved.
            for (ordinal, (time, compute_us)) in times.iter().zip(&compute_times).enumerate() {
                assert!(*compute_us >= time.micros);
                eprintln!("Private unit cost: profile={profile} visit={visit} ordinal={ordinal} backend_us={} compute_us={compute_us}", time.micros);
            }
            measured += count;
        }
        drop(f);
        std::fs::remove_dir_all(root).unwrap();
    }
    assert_eq!(used.len(), measured);
    assert!(measured >= 100);
    eprintln!(
        "Private unit samples: profile={profile} samples={measured} distinct_nonces={}",
        used.len()
    );
}

#[test]
#[ignore = "at least 100 genuine maximum private components; not full native/G3 qualification"]
fn tally_private_unit_musig_cost() {
    measure(Scheme::Musig2);
}

#[test]
#[ignore = "at least 100 genuine maximum private components; not full native/G3 qualification"]
fn tally_private_unit_frost_cost() {
    measure(Scheme::Frost);
}
