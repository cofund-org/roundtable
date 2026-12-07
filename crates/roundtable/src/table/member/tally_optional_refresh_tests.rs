//! Optional history refresh cannot strand already saved original work.
use super::*;
use crate::table::member::PaymentDeliveryPhase;

#[test]
fn tally_optional_refresh_pressure_preserves_original_handoff_both_schemes() {
    for musig in [false, true] {
        for expire in [false, true] {
            let mut f = approval_fixture_from_setup(
                setup_profile(3, if musig { 3 } else { 5 }, musig),
                None,
            );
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
            let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
            f.members[1]
                .commit_approval(&f.wallet, &Chain, &review, f.now)
                .unwrap();
            let mut saved = None;
            for _ in 0..100 {
                f.now += 1;
                tick(
                    &mut f.members[1],
                    &f.wallet,
                    &f.history,
                    Some(f.txid),
                    f.now,
                );
                let act = f.members[1].ledger.fixed_act_lookup(id).unwrap();
                if act
                    .as_ref()
                    .is_some_and(|a| a.result.is_some() && a.released.is_some())
                {
                    saved = act;
                    break;
                }
            }
            let saved = saved.expect("saved approval queued before original handoff");
            let entries = capture.entries();
            assert_eq!(
                entries.len(),
                saved.tally.as_ref().unwrap().components.len()
            );
            assert_eq!(entries.iter().collect::<BTreeSet<_>>().len(), entries.len());
            if expire {
                // Finish the original before advancing the maintenance clock;
                // this variant tests expiry, not renewal of a handoff deadline.
                let mut delivered = false;
                for _ in 0..100 {
                    f.now += 1;
                    tick(
                        &mut f.members[1],
                        &f.wallet,
                        &f.history,
                        Some(f.txid),
                        f.now,
                    );
                    if f.members[1]
                        .payment_delivery(&f.txid, f.now)
                        .unwrap()
                        .is_some_and(|d| d.phase == PaymentDeliveryPhase::Checked)
                    {
                        delivered = true;
                        break;
                    }
                }
                assert!(delivered);
            } else {
                assert!(!f.members[1]
                    .payment_delivery(&f.txid, f.now)
                    .unwrap()
                    .is_some_and(|d| d.phase == PaymentDeliveryPhase::Checked));
            }
            f.now += 1;
            let m = &mut f.members[1];
            assert_ne!(m.courier.maintenance_usable_relays(), 0);
            let artifacts = m.ledger.retained_artifacts(&f.txid).unwrap();
            assert!(!artifacts.is_empty());
            m.ledger
                .connection()
                .execute("UPDATE retained_artifacts SET next_refresh_at=?1", [f.now])
                .unwrap();
            if expire {
                let before = m.ledger.maintenance_snapshot(f.now).unwrap();
                m.drive_maintenance(f.now).unwrap();
                let after = m.ledger.maintenance_snapshot(f.now).unwrap();
                assert_eq!(after.generated, before.generated + 1);
                f.now += crate::table::republication::LIFETIME;
                m.ledger
                    .connection()
                    .execute("UPDATE retained_artifacts SET next_refresh_at=?1", [f.now])
                    .unwrap();
            }
            m.ledger.connection().execute_batch("CREATE TABLE optional_refresh_pressure(body BLOB NOT NULL) STRICT; INSERT INTO optional_refresh_pressure VALUES(zeroblob(58720256));").unwrap();
            assert_eq!(
                m.ledger.preflight_optional_sql(1),
                Err(LedgerError::Capacity)
            );
            let before = m.ledger.maintenance_snapshot(f.now).unwrap();
            let journal = m.ledger.fixed_test_journal().journal_bytes();
            let mints = crate::table::member::spending::retained_mint_observer::Capture::start();
            for _ in 0..3 {
                f.now += 1;
                m.drive_maintenance(f.now).unwrap();
                assert_eq!(
                    mints.count(),
                    0,
                    "capacity refusal must precede optional envelope minting"
                );
                let after = m.ledger.maintenance_snapshot(f.now).unwrap();
                assert_eq!(after.generated, before.generated);
                assert_eq!(after.expired, before.expired + u64::from(expire));
                assert_eq!(m.ledger.fixed_act(id).unwrap(), saved);
                assert_eq!(m.ledger.fixed_test_journal().journal_bytes(), journal);
                assert_eq!(capture.entries(), entries);
            }
            // The unexpired scenario must complete its original handoff under
            // pressure. The expiry scenario completed that handoff before the
            // clock jump; it must not renew or require its old Checked view.
            if !expire {
                let mut delivered = false;
                for _ in 0..100 {
                    f.now += 1;
                    tick(
                        &mut f.members[1],
                        &f.wallet,
                        &f.history,
                        Some(f.txid),
                        f.now,
                    );
                    if f.members[1]
                        .payment_delivery(&f.txid, f.now)
                        .unwrap()
                        .is_some_and(|d| d.phase == PaymentDeliveryPhase::Checked)
                    {
                        delivered = true;
                        break;
                    }
                }
                assert!(
                    delivered,
                    "optional pressure stranded original handoff: musig={musig} expire={expire}"
                );
            }
            let m = &mut f.members[1];
            assert_eq!(m.ledger.fixed_act(id).unwrap(), saved);
            assert_eq!(capture.entries(), entries);
            for original in artifacts {
                assert!(m
                    .ledger
                    .retained_artifacts(&f.txid)
                    .unwrap()
                    .contains(&original));
            }
            assert_eq!(
                m.ledger.maintenance_snapshot(f.now).unwrap().generated,
                before.generated
            );
            m.ledger
                .connection()
                .execute("DELETE FROM optional_refresh_pressure", [])
                .unwrap();
            f.now += 1;
            m.drive_maintenance(f.now).unwrap();
            assert_eq!(mints.count(), 1, "available capacity permits one refresh");
            assert_eq!(
                m.ledger.maintenance_snapshot(f.now).unwrap().generated,
                before.generated + 1
            );
            assert_eq!(m.ledger.fixed_act(id).unwrap(), saved);
            assert_eq!(capture.entries(), entries);
            drop(f.members);
            for layout in f.layouts {
                std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
            }
        }
    }
}
