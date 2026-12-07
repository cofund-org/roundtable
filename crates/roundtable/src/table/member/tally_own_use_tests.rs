//! Exercise the production Member's post-authentication negative-evidence duty.
//! The private test hook supplies an already Checked plan; inbox authentication
//! remains a separate prerequisite and is not bypassed in production.
use super::*;
use crate::table::nonce_marker::{self, NonceMarker};

struct RestoreMarker(Arc<dyn NonceMarker>);
impl Drop for RestoreMarker {
    fn drop(&mut self) {
        nonce_marker::install_for_this_thread(self.0.clone());
    }
}

fn without_marker(subset: bool) {
    let mut f = approval_fixture();
    let checked = f.members[1]
        .fixed_held_session(&f.wallet, &f.txid)
        .unwrap()
        .unwrap();
    let mut groups = checked
        .manifest()
        .groups
        .iter()
        .filter(|group| group.mask & 2 != 0)
        .map(|group| group.mask)
        .collect::<Vec<_>>();
    assert!(groups.len() > 1, "fixture needs multiple selected groups");
    if subset {
        groups.truncate(1);
    }
    let plan = checked.plan(1, &groups).unwrap();
    let member = &mut f.members[1];
    let supply = member.ledger.tally_supply().unwrap();
    let mut selected = BTreeMap::new();
    for (offer_id, mask) in &plan.claims {
        let crate::motion::sign_protocol::ManifestOffer::Tally(offer) = checked
            .manifest()
            .offers
            .iter()
            .find(|offer| offer.id().ok() == Some(*offer_id))
            .unwrap()
        else {
            panic!("Tally offer");
        };
        let allocation = supply.windows[&offer.header.id().unwrap()].allocation;
        *selected.entry(allocation).or_insert(0u32) |= *mask;
    }
    assert!(!selected.is_empty());
    let before = member.ledger.nonce_windows().unwrap();
    assert!(selected
        .iter()
        .all(|(id, mask)| before.windows[id].used() & *mask == 0));
    let restore = RestoreMarker(nonce_marker::installed().unwrap());
    nonce_marker::clear_for_this_thread();
    assert!(nonce_marker::installed().is_none());
    let entries = crate::motion::signing_context::private_entry_observer::Capture::start();
    member
        .fixed_test_burn_own_positions(&checked, &groups)
        .unwrap();
    let after = member.ledger.nonce_windows().unwrap();
    for (id, old) in &before.windows {
        let new = &after.windows[id];
        if let Some(mask) = selected.get(id) {
            assert_eq!(new.used(), old.used() | *mask);
            assert_eq!(new.skipped, old.skipped | *mask);
            assert_eq!(
                new.claims, old.claims,
                "public use cannot create a private claim"
            );
            assert_eq!(new.retired, old.retired);
        } else {
            assert_eq!(new, old, "unrelated allocation changed");
        }
    }
    assert!(member
        .ledger
        .exact_authorization(&f.txid)
        .unwrap()
        .is_none());
    assert!(entries.entries().is_empty());
    // Repeated proof is idempotent even while the marker remains absent.
    let bytes = member.ledger.fixed_test_journal().journal_bytes();
    member
        .fixed_test_burn_own_positions(&checked, &groups)
        .unwrap();
    assert_eq!(member.ledger.fixed_test_journal().journal_bytes(), bytes);
    member.ledger.checkpoint_journal_for_test().unwrap();
    drop(restore);
    drop(f.members);
    let reopened = Ledger::open(&f.layouts[1], &mut OsEntropy).unwrap();
    assert_eq!(reopened.nonce_windows().unwrap().windows, after.windows);
    assert!(entries.entries().is_empty());
    drop(reopened);
    for layout in f.layouts {
        std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
    }
}

#[test]
fn tally_own_use_absent_marker_records_exact_selected_bits() {
    without_marker(false);
}
#[test]
fn tally_own_use_absent_marker_partial_group_does_not_burn_other_groups() {
    without_marker(true);
}
