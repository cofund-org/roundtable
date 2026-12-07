//! Repeated relay rows share only one status call's fresh event observation.
use super::*;
use crate::{
    socket::outbox::{PublicationState, PublicationUpdate},
    store::orderings::CommitBatch,
    table::member::proposals::check_observer::Capture,
};

fn pending_relay_rows(
    m: &mut Member,
    saved: &crate::store::fixed_acts::Act,
    now: u64,
) -> crate::table::tally_delivery::Bundle {
    let id = saved.plan.id().unwrap();
    let bundle = m.ledger.tally_dependencies(id).unwrap().unwrap();
    for item in bundle.items() {
        m.ledger
            .connection()
            .execute("DELETE FROM outbox WHERE event_id=?1", [item.id.as_slice()])
            .unwrap();
        m.ledger
            .connection()
            .execute(
                "DELETE FROM tally_delivery_receipts WHERE event=?1",
                [item.id.as_slice()],
            )
            .unwrap();
    }
    m.ledger
        .musig2_chain_checked(Txid::from_byte_array(saved.txid), true);
    for _ in bundle.items() {
        assert!(m.tally_queue_dependency(id, now).unwrap());
    }
    let updates: Vec<_> = bundle
        .items()
        .iter()
        .flat_map(|item| {
            (0..m.relays.len() as u8).map(move |relay| PublicationUpdate {
                event_id: item.id,
                relay,
                state: PublicationState::Pending {
                    not_before: now + 30,
                    failures: 1,
                    reason: None,
                },
            })
        })
        .collect();
    m.ledger
        .commit_inbound(CommitBatch {
            updates: &updates,
            ..Default::default()
        })
        .unwrap();
    assert_ne!(m.courier.maintenance_usable_relays(), 0);
    bundle
}

#[test]
fn tally_status_projection_shares_checks_without_retaining_permission() {
    let (mut f, saved, private) = dependency_projection_tests::released_fragmented_fixture(16, 3);
    let entries = private.entries();
    let id = saved.plan.id().unwrap();
    let m = &mut f.members[1];
    let supply = m.ledger.tally_supply().unwrap();
    let bundle = pending_relay_rows(m, &saved, f.now);
    assert_eq!(m.relays.len(), 3);
    assert_eq!(bundle.items().len(), 3);
    let single = {
        let observe = Capture::start();
        assert!(m
            .proposal_send_allowed(&bundle.items()[0].id, f.now)
            .unwrap());
        observe.counts()
    };
    let status = {
        let observe = Capture::start();
        m.maintenance_status(f.now).unwrap();
        observe.counts()
    };
    let multiplicity: Vec<_> = bundle
        .items()
        .iter()
        .map(|i| status.sends.get(&i.id).copied().unwrap_or(0))
        .collect();
    eprintln!("Status checks: original_items=3 relay_rows=9 per_event={multiplicity:?} standalone_reopens={}", single.inners.values().sum::<usize>());
    assert_eq!(
        multiplicity,
        [1, 1, 1],
        "status repeated exact event checks for relay rows"
    );
    assert!(
        single.inners.is_empty(),
        "an authenticated wrap reopened its same inner seal"
    );

    // A completed status observation never authorizes a send or a later status.
    for fresh in [false, true] {
        m.ledger.musig2_chain_checked(f.txid, fresh);
        let observe = Capture::start();
        for item in bundle.items() {
            assert_eq!(m.proposal_send_allowed(&item.id, f.now).unwrap(), fresh);
        }
        assert_eq!(observe.counts().sends.len(), 3);
    }
    {
        let observe = Capture::start();
        m.maintenance_status(f.now).unwrap();
        for item in bundle.items() {
            assert_eq!(observe.counts().sends.get(&item.id), Some(&1));
        }
    }
    // No retained proof hides a newly missing protected release source. The
    // ordinary snapshot must preserve the existing reopen/refusal boundary.
    let reference = saved.dependencies.as_ref().unwrap();
    let path = f.layouts[1]
        .signing
        .join("objects")
        .join(crate::socket::event::lower_hex(&reference.digest));
    let hidden = path.with_extension("status-test-hidden");
    std::fs::rename(&path, &hidden).unwrap();
    assert!(m
        .proposal_send_allowed(&bundle.items()[0].id, f.now)
        .is_err());
    assert!(m.maintenance_status(f.now).is_err());
    assert_eq!(m.ledger.fixed_act(id).unwrap(), saved);
    assert_eq!(m.ledger.tally_supply().unwrap(), supply);
    assert_eq!(private.entries(), entries);
    assert!(m.snapshot_at(f.now).reopen_required);
    std::fs::rename(&hidden, &path).unwrap();
    drop(f.members);
    for layout in f.layouts {
        std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
    }
}

/// One maximum payment on the maximum relay count, not the full G3 inventory
/// of multiple payments, native physical storage, or suspension schedules.
#[test]
#[ignore = "100-sample maximum-payment status diagnosis; not overall G3"]
fn tally_status_projection_maximum_cost() {
    let (mut f, saved, private) = dependency_projection_tests::released_fragmented_fixture(32, 8);
    let entries = private.entries();
    let m = &mut f.members[1];
    let bundle = pending_relay_rows(m, &saved, f.now);
    assert_eq!(m.relays.len(), 8);
    assert_eq!(bundle.items().len(), 5);
    let journal = m.ledger.fixed_test_journal().journal_bytes();
    let supply = m.ledger.tally_supply().unwrap();
    let mut samples = Vec::new();
    for n in 0..100 {
        let observe = Capture::start();
        let start = Instant::now();
        let status = m.maintenance_status(f.now).unwrap();
        let us = start.elapsed().as_micros();
        std::hint::black_box(status);
        let counts = observe.counts();
        for item in bundle.items() {
            assert_eq!(counts.sends.get(&item.id), Some(&1));
        }
        eprintln!("Maximum status cost: sample={n} inputs=32 relays=8 dependency_items=5 unique_checks={} work_us={us}", counts.sends.len());
        samples.push(us);
    }
    samples.sort_unstable();
    eprintln!(
        "Maximum status summary: samples=100 p50_us={} p95_us={} max_us={}",
        samples[49], samples[94], samples[99]
    );
    assert_eq!(m.ledger.fixed_test_journal().journal_bytes(), journal);
    assert_eq!(m.ledger.tally_supply().unwrap(), supply);
    assert_eq!(private.entries(), entries);
    drop(f.members);
    for layout in f.layouts {
        std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
    }
}
