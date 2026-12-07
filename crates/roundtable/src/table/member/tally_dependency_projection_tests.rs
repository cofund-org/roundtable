//! Real released, fragmented dependencies: one authenticated publication per
//! turn, current protected source, and no repeated private entry during repair.
use super::*;
use crate::table::tally_delivery::{artifact_observer, Bundle};

pub(super) fn released_fragmented_fixture(
    inputs: usize,
    relay_count: u16,
) -> (
    ApprovalFixture<CrashWallet>,
    crate::store::fixed_acts::Act,
    crate::motion::signing_context::private_entry_observer::Capture,
) {
    assert!((1..=32).contains(&inputs) && (1..=8).contains(&relay_count));
    let relays = (1..=relay_count)
        .map(|port| format!("ws://127.0.0.1:{port}/"))
        .collect();
    let (members, layouts, _, psbt) = setup_profile_with_relays(3, 5, false, relays);
    let (mut psbt, wallet) = largest_payment(&members, &psbt);
    // The cosigner appears in three of the six FROST groups.
    psbt.unsigned_tx.input.truncate(inputs);
    psbt.inputs.truncate(inputs);
    psbt.unsigned_tx.output.truncate(inputs);
    psbt.outputs.truncate(inputs);
    let mut f = approval_fixture_from_setup_with_supply(
        (members, layouts, wallet, psbt),
        None,
        inputs as u32 * 3,
    );
    let checked = f.members[1]
        .fixed_held_session(&f.wallet, &f.txid)
        .unwrap()
        .unwrap();
    let groups: Vec<_> = checked
        .manifest()
        .groups
        .iter()
        .filter(|g| g.mask & 2 != 0)
        .map(|g| g.mask)
        .collect();
    let id = checked.plan(1, &groups).unwrap().id().unwrap();
    let review = f.members[1].review_motion(&f.wallet, &f.txid).unwrap();
    let private = crate::motion::signing_context::private_entry_observer::Capture::start();
    f.members[1]
        .commit_approval(&f.wallet, &Chain, &review, f.now)
        .unwrap();
    // A cooperative yield can run again within one second. Use the same
    // elapsed clock for the whole visit, including the original read/approval
    // deadlines. Retain the former total time bound for fixture setup.
    let began = std::time::Instant::now();
    let epoch = f.now;
    let setup_seconds = (80 + inputs * 12) as u64;
    let mut saved = None;
    for _ in 0..8192 {
        let elapsed = began.elapsed().as_secs();
        if elapsed >= setup_seconds {
            break;
        }
        f.now = epoch + elapsed;
        tick(
            &mut f.members[1],
            &f.wallet,
            &f.history,
            Some(f.txid),
            f.now,
        );
        drain_storage(&mut f.members[1]).unwrap();
        let act = f.members[1].ledger.fixed_act_lookup(id).unwrap();
        if act
            .as_ref()
            .is_some_and(|a| a.result.is_some() && a.released.is_some())
        {
            saved = act;
            break;
        }
    }
    let saved = saved.unwrap_or_else(|| {
        let member = &f.members[1];
        panic!("original cosigner must finish its vector: elapsed={:?} stage={} private={} original_read={:?}",
            began.elapsed(), member.tally_test_signing_stage(), private.entries().len(),
            member.tally_test_signing_read());
    });
    let entries = private.entries();
    assert_eq!(entries.len(), inputs * 3);
    (f, saved, private)
}

#[test]
fn tally_dependency_projection_bounds_crypto_and_preserves_exact_recovery() {
    let (mut f, saved, private) = released_fragmented_fixture(16, 1);
    let entries = private.entries();
    let id = saved.plan.id().unwrap();
    let other_publisher = f.members[0].publisher.public();
    let m = &mut f.members[1];
    let supply = m.ledger.tally_supply().unwrap();
    let bundle = m.ledger.tally_dependencies(id).unwrap().unwrap();
    let count = bundle.items().len();
    assert!(count > 1, "the control needs real fragmentation");
    assert_eq!(
        bundle
            .artifacts(&m.stream, m.identity.wallet_id, m.publisher.public())
            .unwrap()
            .len(),
        count
    );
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
    m.ledger.musig2_chain_checked(f.txid, true);
    for item in bundle.items() {
        let work = artifact_observer::Capture::start();
        assert!(m.tally_queue_dependency(id, f.now).unwrap());
        assert_eq!(
            work.count(),
            1,
            "one queue turn reauthenticated unrelated envelopes"
        );
        assert!(m
            .ledger
            .tally_dependency_projected(id, item.id, item.logical, m.relay_list_hash)
            .unwrap());
        let queued: (Vec<u8>, u64, u32) = m
            .ledger
            .connection()
            .query_row(
                "SELECT event_json,created_at,size_class FROM outbox WHERE event_id=?1",
                [item.id.as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(queued, (item.event.clone(), item.at, item.class));
    }
    {
        let work = artifact_observer::Capture::start();
        assert!(!m.tally_queue_dependency(id, f.now).unwrap());
        assert_eq!(
            work.count(),
            0,
            "already projected originals need no new envelope checks"
        );
    }
    // An otherwise exact projection for an old relay set is not current.
    let first = &bundle.items()[0];
    m.ledger
        .connection()
        .execute(
            "DELETE FROM outbox WHERE event_id=?1",
            [first.id.as_slice()],
        )
        .unwrap();
    m.ledger
        .connection()
        .execute(
            "INSERT INTO tally_delivery_receipts(event,relay_hash,txid,acknowledged,all_accepted) VALUES(?1,?2,?3,7,1)",
            rusqlite::params![first.id.as_slice(), [0x72u8; 32].as_slice(), saved.txid.as_slice()],
        )
        .unwrap();
    assert!(!m
        .ledger
        .tally_dependency_projected(id, first.id, first.logical, m.relay_list_hash)
        .unwrap());
    {
        let work = artifact_observer::Capture::start();
        assert!(m.tally_queue_dependency(id, f.now).unwrap());
        assert_eq!(work.count(), 1);
        assert!(m
            .ledger
            .tally_dependency_projected(id, first.id, first.logical, m.relay_list_hash)
            .unwrap());
    }
    // Selecting by protected metadata must still authenticate every emitted
    // item's outer and logical binding. These malformed copies are never
    // installed as a production bundle or used as private authority.
    let mut bytes = bundle.encode().unwrap();
    let first_logical = 5 + 32 + 1 + 32;
    bytes[first_logical] ^= 1;
    let changed = Bundle::decode(&bytes).unwrap();
    assert!(changed
        .artifact(0, &m.stream, m.identity.wallet_id, m.publisher.public())
        .is_err());
    assert!(bundle
        .artifact(0, &m.stream, [0x73; 32], m.publisher.public())
        .is_err());
    assert!(bundle
        .artifact(0, &m.stream, m.identity.wallet_id, other_publisher)
        .is_err());
    // Even an entirely projected closure must read the current protected file.
    let reference = saved.dependencies.as_ref().unwrap();
    let path = f.layouts[1]
        .signing
        .join("objects")
        .join(crate::socket::event::lower_hex(&reference.digest));
    let original = std::fs::read(&path).unwrap();
    let mut damaged = original.clone();
    *damaged.last_mut().unwrap() ^= 1;
    std::fs::write(&path, &damaged).unwrap();
    {
        let work = artifact_observer::Capture::start();
        assert!(m.tally_queue_dependency(id, f.now).is_err());
        assert_eq!(work.count(), 0);
    }
    std::fs::write(&path, &original).unwrap();
    let missing = path.with_extension("projection-test-hidden");
    std::fs::rename(&path, &missing).unwrap();
    assert!(m.tally_queue_dependency(id, f.now).is_err());
    std::fs::rename(&missing, &path).unwrap();
    assert!(!m.tally_queue_dependency(id, f.now).unwrap());
    assert_eq!(m.ledger.fixed_act(id).unwrap(), saved);
    assert_eq!(m.ledger.tally_supply().unwrap(), supply);
    assert_eq!(private.entries(), entries);
    eprintln!("Dependency projection: items={count} inputs=16 components=48 one_check_per_missing=true unchanged_private_entries=true");
    drop(f.members);
    for layout in f.layouts {
        std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
    }
}
