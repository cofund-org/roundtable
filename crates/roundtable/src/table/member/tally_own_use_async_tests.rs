use super::*;
use crate::{
    store::orderings::{
        fixed_inbox::{Candidate, Table},
        journal_worker,
    },
    table::{
        member::TallyRetirementStatus,
        nonce_marker::{self, NonceMarker},
    },
};

struct RestoreMarker(Arc<dyn NonceMarker>);
impl Drop for RestoreMarker {
    fn drop(&mut self) {
        nonce_marker::install_for_this_thread(self.0.clone());
    }
}
fn copy_store(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).unwrap();
    std::fs::set_permissions(to, std::fs::metadata(from).unwrap().permissions()).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_store(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}
struct Fixture<W = Wallet> {
    f: ApprovalFixture<W>,
    checked: crate::motion::signing_context::Checked,
    slot: [u8; 32],
    expected: BTreeMap<[u8; 16], u32>,
    backup: std::path::PathBuf,
    before: crate::store::nonce_windows::Index,
    _marker: RestoreMarker,
}
fn restored(subset: bool) -> Fixture {
    restored_mode(subset, false)
}
fn restored_mode(subset: bool, musig: bool) -> Fixture {
    restored_fixture(approval_fixture_mode(musig, None), subset)
}

fn restored_fixture<W: WalletView>(mut f: ApprovalFixture<W>, subset: bool) -> Fixture<W> {
    let final_cosigner = f.members[1].identity.threshold == 2;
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
    let root = f.layouts[1].database.parent().unwrap().to_path_buf();
    let backup = root.with_extension("own-use-backup");
    let spare = root.with_extension("own-use-spare");
    std::fs::create_dir(&spare).unwrap();
    f.members[1].tally.as_mut().unwrap().disconnect();
    let temporary = Ledger::open(&StoreLayout::beside(&spare, "member"), &mut OsEntropy).unwrap();
    drop(std::mem::replace(&mut f.members[1].ledger, temporary));
    copy_store(&root, &backup);
    f.members[1].ledger = Ledger::open(&f.layouts[1], &mut OsEntropy).unwrap();
    std::fs::remove_dir_all(spare).unwrap();
    let review = f.members[1].review_motion(&f.wallet, &f.txid).unwrap();
    f.members[1]
        .commit_approval(&f.wallet, &Chain, &review, f.now)
        .unwrap();
    for _ in 0..120 {
        f.now += 1;
        if final_cosigner {
            // Capture the public approval before the two-signature group is completed
            // and its local act can be collected by the general application pump.
            // These are the actual preparation and signing consumers.
            let m = &mut f.members[1];
            drain_storage(m).unwrap();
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
                && m.tally_approval(&checked, &groups, f.now)
                    .unwrap()
                    .is_some()
            {
                break;
            }
            continue;
        }
        tick(
            &mut f.members[1],
            &f.wallet,
            &f.history,
            Some(f.txid),
            f.now,
        );
        if f.members[1]
            .ledger
            .fixed_act_lookup(id)
            .unwrap()
            .is_some_and(|a| a.released.is_some())
        {
            break;
        }
    }
    let act = f.members[1].ledger.fixed_act(id).unwrap();
    assert!(final_cosigner || act.released.is_some());
    let mut approval = crate::motion::sign_protocol::Approval::decode(
        &f.members[1]
            .ledger
            .fixed_read(act.result.as_ref().unwrap())
            .unwrap(),
    )
    .unwrap();
    if subset {
        approval.contributions.truncate(1);
    }
    checked.verify_approval(approval.clone(), 1).unwrap();
    let m = &mut f.members[1];
    let seal = crate::envelope::build::build_seal(
        &m.stream,
        &m.seal,
        &Payload::FixedSigning {
            wallet_id: m.identity.wallet_id,
            unsigned_txid: f.txid,
            body: approval.encode().unwrap(),
        },
        &m.identity.wallet_id,
        f.now,
        &mut m.runtime,
    )
    .unwrap();
    m.tally.as_mut().unwrap().disconnect();
    restart(m, &StoreLayout::beside(&backup, "member"), "own-use-async");
    // This store is older than the member's memory. A real restore opens a new
    // member, whose relay progress is read from the restored store; without
    // that the next relay progress write names a predecessor the backup never
    // held and the store refuses it.
    m.courier.restore_recovery(
        &m.identity.wallet_id,
        &m.ledger.recovery_checkpoints().unwrap(),
        f.now,
    );
    assert!(m.ledger.exact_authorization(&f.txid).unwrap().is_none());
    m.frost_share = None;
    m.clear_tally_chain();
    let before = m.ledger.nonce_windows().unwrap();
    let supply = m.ledger.tally_supply().unwrap();
    let mut expected = BTreeMap::new();
    for (offer, mask) in checked.plan(1, &approval.selected()).unwrap().claims {
        let crate::motion::sign_protocol::ManifestOffer::Tally(offer) = checked
            .manifest()
            .offers
            .iter()
            .find(|o| o.id().ok() == Some(offer))
            .unwrap()
        else {
            panic!("Tally offer");
        };
        let id = supply.windows[&offer.header.id().unwrap()].allocation;
        *expected.entry(id).or_insert(0) |= mask;
    }
    let opened = crate::envelope::open::open_seal(&m.stream, &m.identity.wallet_id, &seal).unwrap();
    let owners = m.joins.values().map(|(key, _)| *key).collect::<Vec<_>>();
    let candidate = Candidate::prepare(
        &opened,
        &Table {
            wallet: m.identity.wallet_id,
            configuration: checked.profile().configuration,
            scheme: m.fixed_scheme().unwrap(),
            owners: &owners,
            local: Some(1),
        },
    )
    .unwrap()
    .unwrap();
    m.ledger
        .fixed_intake(candidate, owners.len() as u8, f.now)
        .unwrap();
    let slot = m
        .ledger
        .fixed_session_approvals(&f.txid, checked.id())
        .unwrap()[0];
    let marker = RestoreMarker(nonce_marker::installed().unwrap());
    nonce_marker::clear_for_this_thread();
    Fixture {
        f,
        checked,
        slot,
        expected,
        backup,
        before,
        _marker: marker,
    }
}
#[path = "tally_approval_recovery_tests.rs"]
mod approval_recovery_tests;
// A different author's structurally valid object is ahead of the original
// signer in the fair cursor after the first pass. It must not steal resumption.
fn queued_other(f: &mut Fixture) -> [u8; 32] {
    let body = f.f.members[1]
        .ledger
        .fixed_read_object(f.slot)
        .unwrap()
        .body;
    let mut approval = crate::motion::sign_protocol::Approval::decode(&body).unwrap();
    let author = (approval.contributions[0].group & !3).trailing_zeros() as usize;
    assert!(author < f.f.members.len());
    approval.author = author as u8;
    let other = &mut f.f.members[author];
    let seal = crate::envelope::build::build_seal(
        &other.stream,
        &other.seal,
        &Payload::FixedSigning {
            wallet_id: other.identity.wallet_id,
            unsigned_txid: f.f.txid,
            body: approval.encode().unwrap(),
        },
        &other.identity.wallet_id,
        f.f.now,
        &mut other.runtime,
    )
    .unwrap();
    let m = &mut f.f.members[1];
    let opened = crate::envelope::open::open_seal(&m.stream, &m.identity.wallet_id, &seal).unwrap();
    let owners = m.joins.values().map(|(key, _)| *key).collect::<Vec<_>>();
    let candidate = Candidate::prepare(
        &opened,
        &Table {
            wallet: m.identity.wallet_id,
            configuration: f.checked.profile().configuration,
            scheme: m.fixed_scheme().unwrap(),
            owners: &owners,
            local: Some(1),
        },
    )
    .unwrap()
    .unwrap();
    m.ledger
        .fixed_intake(candidate, owners.len() as u8, f.f.now)
        .unwrap();
    m.ledger
        .fixed_session_approvals(&f.f.txid, f.checked.id())
        .unwrap()
        .into_iter()
        .find(|slot| *slot != f.slot)
        .unwrap()
}
fn inbox_state(m: &Member, slot: [u8; 32]) -> u8 {
    m.ledger
        .connection()
        .query_row(
            "SELECT state FROM fixed_inbox_slots WHERE slot=?1",
            [slot.as_slice()],
            |row| row.get(0),
        )
        .unwrap()
}
// The storage tests stop at the original journal boundary. Run only the
// intervening public components, without advancing the clock or draining a write.
fn reduce_approval(
    member: &mut Member,
    wallet: &impl WalletView,
    now: u64,
    slot: [u8; 32],
) -> Result<bool, SpendError> {
    let result = member.fixed_progress_inbox(wallet, now)?;
    if member.fixed_inbox_check.is_none() || !member.public_inbox_continuation_ready() {
        return Ok(result);
    }
    assert!(!result);
    let approval = crate::motion::sign_protocol::Approval::decode(
        &member.ledger.fixed_read_object(slot)?.body,
    )
    .unwrap();
    let components: usize = approval
        .contributions
        .iter()
        .map(|c| c.partials.len())
        .sum();
    let end = crate::elapsed::Deadline::after(Duration::from_secs(30)).unwrap();
    let mut steps = 0;
    while member.public_inbox_continuation_ready() {
        assert!(
            end.remaining().is_ok(),
            "original and approval proof did not settle"
        );
        assert!(member.continue_public_inbox_until(wallet, now, end)?);
        steps += 1;
    }
    if member.fixed_inbox_check.is_none() {
        // A source can be rejected while its cold original is checked.
        // Refusal removes the optional inbox row; it is not an acceptance.
        assert!(!member.storage_pending());
        return Ok(true);
    }
    assert!(steps >= components - 1);
    assert_eq!(inbox_state(member, slot), 0);
    member.fixed_progress_inbox(wallet, now)
}

fn assert_burn<W>(f: &Fixture<W>, ledger: &Ledger) {
    let after = ledger.nonce_windows().unwrap();
    for (id, old) in &f.before.windows {
        let new = &after.windows[id];
        let mask = f.expected.get(id).copied().unwrap_or(0);
        assert_eq!(new.skipped, old.skipped | mask);
        assert_eq!(new.claims, old.claims);
        assert_eq!(new.retired, old.retired);
    }
}
fn start_held(f: &mut Fixture) -> std::sync::mpsc::SyncSender<()> {
    let (lane, observed, release) = journal_worker::Reservation::gated_once();
    let m = &mut f.f.members[1];
    m.tally_test_next_own_use_lane(lane);
    assert!(!reduce_approval(m, &f.f.wallet, f.f.now, f.slot).unwrap());
    assert!(m.storage_pending());
    for _ in 0..40 {
        assert!(!m.poll_tally_storage_completion().unwrap());
        if observed.try_recv().is_ok() {
            return release;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    panic!("no held evidence append");
}
#[test]
fn tally_own_use_async_inbox_waits_for_exact_durable_subset_before_counting() {
    let mut f = restored(true);
    assert_ne!(queued_other(&mut f), f.slot);
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let release = start_held(&mut f);
    let m = &mut f.f.members[1];
    let changes: u64 = m
        .ledger
        .connection()
        .query_row("SELECT total_changes()", [], |r| r.get(0))
        .unwrap();
    for _ in 0..5 {
        assert!(!reduce_approval(m, &f.f.wallet, f.f.now, f.slot).unwrap());
        assert!(
            m.drive_once_until(
                &f.f.wallet,
                &At,
                f.f.now,
                crate::elapsed::Deadline::expired()
            )
            .unwrap()
            .cooperative_yield
        );
        assert_eq!(inbox_state(m, f.slot), 0);
    }
    assert_eq!(
        m.ledger
            .connection()
            .query_row::<u64, _, _>("SELECT total_changes()", [], |r| r.get(0))
            .unwrap(),
        changes
    );
    release.send(()).unwrap();
    drain_storage(m).unwrap();
    assert_eq!(
        inbox_state(m, f.slot),
        0,
        "storage completion cannot accept the inbox object"
    );
    assert!(reduce_approval(m, &f.f.wallet, f.f.now, f.slot).unwrap());
    assert_eq!(inbox_state(m, f.slot), 1);
    assert_eq!(
        m.fixed_inbox_after, 1,
        "completed evidence must resume its original object before the fair cursor"
    );
    assert!(
        m.ledger
            .exact_authorization(&f.f.txid)
            .unwrap()
            .unwrap()
            .recovered
    );
    assert_burn(&f, &f.f.members[1].ledger);
    assert!(capture.entries().is_empty());
    // Repeating exact evidence neither schedules another write nor grows the log.
    let m = &mut f.f.members[1];
    let size = m.ledger.fixed_test_journal().journal_bytes();
    assert!(
        !m.fixed_complete_session(&f.f.wallet, &f.checked, f.f.now)
            .unwrap()
            .pending
    );
    assert_eq!(m.ledger.fixed_test_journal().journal_bytes(), size);
}
#[test]
fn tally_own_use_async_retirement_finishes_burn_without_acceptance_or_consent() {
    let mut f = restored(false);
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let events = f.f.history.lock().unwrap().events.clone();
    let release = start_held(&mut f);
    let mut retired = f.f.members.remove(1).retire_tally_completion().unwrap();
    assert_eq!(retired.poll(), TallyRetirementStatus::Pending);
    release.send(()).unwrap();
    assert_eq!(
        drain_retirement(&mut retired),
        TallyRetirementStatus::Released
    );
    let ledger = Ledger::open(&StoreLayout::beside(&f.backup, "member"), &mut OsEntropy).unwrap();
    assert_burn(&f, &ledger);
    assert!(ledger.exact_authorization(&f.f.txid).unwrap().is_none());
    let state: u8 = ledger
        .connection()
        .query_row(
            "SELECT state FROM fixed_inbox_slots WHERE slot=?1",
            [f.slot.as_slice()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(state, 0);
    assert_eq!(f.f.history.lock().unwrap().events, events);
    assert!(capture.entries().is_empty());
}

#[test]
fn tally_own_use_async_worker_pressure_keeps_authenticated_object_pending() {
    let mut f = restored(true);
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    // Other fixture members can retain a supply worker after preprocessing.
    // As in the approval-recovery pressure control, retire those unrelated
    // owners and finish invoked writes before taking all four shared slots.
    for (seat, peer) in f.f.members.iter_mut().enumerate() {
        if seat != 1 {
            eprintln!(
                "own-use pressure setup: closing seat={seat} supply_pending={} storage_pending={}",
                peer.tally.as_ref().unwrap().supply_local_pending(),
                peer.storage_pending()
            );
            peer.tally.as_mut().unwrap().disconnect();
            drain_storage(peer).unwrap();
            assert!(!peer.storage_pending());
        }
    }
    let mut lanes = Vec::new();
    let until = crate::elapsed::Deadline::after(Duration::from_secs(3)).unwrap();
    while lanes.len() < 4 {
        match journal_worker::Reservation::new() {
            Ok(lane) => lanes.push(lane),
            Err(LedgerError::Capacity) => {
                assert!(
                    until.remaining().is_ok(),
                    "reserved {} of four pressure lanes; subject stage={} pending={}",
                    lanes.len(),
                    f.f.members[1].tally_test_signing_stage(),
                    f.f.members[1].storage_pending()
                );
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(error) => panic!("{error:?}"),
        }
    }
    assert!(matches!(
        journal_worker::Reservation::new(),
        Err(LedgerError::Capacity)
    ));
    let m = &mut f.f.members[1];
    let before = m.ledger.fixed_test_journal().journal_bytes();
    assert!(!reduce_approval(m, &f.f.wallet, f.f.now, f.slot).unwrap());
    assert!(!m.storage_pending(), "no worker was admitted");
    assert_eq!(inbox_state(m, f.slot), 0);
    assert_eq!(m.ledger.fixed_test_journal().journal_bytes(), before);
    assert!(m.ledger.exact_authorization(&f.f.txid).unwrap().is_none());
    drop(lanes);
    let until = crate::elapsed::Deadline::after(Duration::from_secs(3)).unwrap();
    while !m.storage_pending() {
        assert!(!reduce_approval(m, &f.f.wallet, f.f.now, f.slot).unwrap());
        assert!(until.remaining().is_ok());
        std::thread::sleep(Duration::from_millis(1));
    }
    drain_storage(m).unwrap();
    assert!(reduce_approval(m, &f.f.wallet, f.f.now, f.slot).unwrap());
    assert_eq!(inbox_state(m, f.slot), 1);
    assert_burn(&f, &f.f.members[1].ledger);
    assert!(capture.entries().is_empty());
}

#[test]
fn tally_own_use_async_reauthenticates_original_before_scheduling_evidence() {
    let mut f = restored(true);
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let body = f.f.members[1]
        .ledger
        .fixed_read_object(f.slot)
        .unwrap()
        .body;
    let foreign = &mut f.f.members[2];
    let seal = crate::envelope::build::build_seal(
        &foreign.stream,
        &foreign.seal,
        &Payload::FixedSigning {
            wallet_id: foreign.identity.wallet_id,
            unsigned_txid: f.f.txid,
            body,
        },
        &foreign.identity.wallet_id,
        f.f.now,
        &mut foreign.runtime,
    )
    .unwrap();
    let m = &mut f.f.members[1];
    m.ledger
        .connection()
        .execute(
            "UPDATE fixed_inbox_parts SET seal=?1 WHERE slot=?2",
            rusqlite::params![seal, f.slot.as_slice()],
        )
        .unwrap();
    assert!(reduce_approval(m, &f.f.wallet, f.f.now, f.slot).unwrap());
    assert!(!m.storage_pending());
    assert_eq!(m.ledger.nonce_windows().unwrap(), f.before);
    assert!(m.ledger.exact_authorization(&f.f.txid).unwrap().is_none());
    let exists: bool = m
        .ledger
        .connection()
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM fixed_inbox_slots WHERE slot=?1)",
            [f.slot.as_slice()],
            |row| row.get(0),
        )
        .unwrap();
    assert!(!exists, "rejected optional evidence must be removed");
    assert!(capture.entries().is_empty());
}

impl<W> Drop for Fixture<W> {
    fn drop(&mut self) {
        self.f.members.clear();
        for layout in &self.f.layouts {
            let _ = std::fs::remove_dir_all(layout.database.parent().unwrap());
        }
        let _ = std::fs::remove_dir_all(&self.backup);
    }
}

#[test]
fn tally_own_use_completed_receipt_releases_handoff_priority_frost() {
    completed_own_use_receipt_priority(false);
}

#[test]
fn tally_own_use_completed_receipt_releases_handoff_priority_musig2() {
    completed_own_use_receipt_priority(true);
}

fn completed_own_use_receipt_priority(musig: bool) {
    let mut f = restored_mode(true, musig);
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    assert!(!f.f.members[1].tally_payment_continuation_pending());
    let release = start_held(&mut f);
    let m = &mut f.f.members[1];
    assert!(m.storage_pending());
    assert_eq!(inbox_state(m, f.slot), 0);
    release.send(()).unwrap();
    drain_storage(m).unwrap();
    assert_eq!(inbox_state(m, f.slot), 0);
    assert_eq!(
        m.tally_test_payment_continuations(),
        (None, false, Some(true), false)
    );
    assert!(
        m.tally_payment_continuation_pending(),
        "durable negative evidence must resume its original authenticated inbox object"
    );
    assert!(reduce_approval(m, &f.f.wallet, f.f.now, f.slot).unwrap());
    assert_eq!(inbox_state(m, f.slot), 1);
    assert!(!m.storage_pending());
    let owners = m.tally_test_payment_continuations();
    assert_eq!(
        owners,
        (None, false, Some(false), false),
        "the authenticated consumed receipt must remain available for exact replay"
    );
    eprintln!(
        "Completed own-use priority: musig={musig} owners={owners:?} pending={}",
        m.tally_payment_continuation_pending()
    );
    assert!(
        !m.tally_payment_continuation_pending(),
        "a consumed own-use receipt is retained evidence, not unfinished inbox work"
    );
    let journal = m.ledger.fixed_test_journal().journal_bytes();
    assert!(
        !m.fixed_complete_session(&f.f.wallet, &f.checked, f.f.now)
            .unwrap()
            .pending
    );
    assert_eq!(m.ledger.fixed_test_journal().journal_bytes(), journal);
    assert!(!m.tally_payment_continuation_pending());
    assert!(capture.entries().is_empty());
    assert_burn(&f, &f.f.members[1].ledger);
}

#[test]
fn retained_inbox_approval_checks_each_partial_before_ordinary_adoption() {
    let mut f = restored(false);
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let m = &mut f.f.members[1];
    // Isolate the approval partials here. The separate cold-original test
    // requires the root proof itself to be scheduled after restart.
    assert!(!m
        .fixed_held_sessions(&f.f.wallet, &f.f.txid)
        .unwrap()
        .is_empty());
    let object = m.ledger.fixed_read_object(f.slot).unwrap();
    let approval = crate::motion::sign_protocol::Approval::decode(&object.body).unwrap();
    let components: usize = approval
        .contributions
        .iter()
        .map(|c| c.partials.len())
        .sum();
    assert!(components > 1);
    let original = m.ledger.fixed_test_journal().journal_bytes();
    let events = f.f.history.lock().unwrap().ordinary_steps;
    let end = crate::elapsed::Deadline::after(Duration::from_secs(30)).unwrap();
    assert!(!m
        .continue_public_inbox_until(&f.f.wallet, f.f.now, end)
        .unwrap());
    assert!(!m.fixed_progress_inbox(&f.f.wallet, f.f.now).unwrap());
    assert!(!m
        .continue_public_inbox_until(
            &f.f.wallet,
            f.f.now,
            crate::elapsed::Deadline::expired()
        )
        .unwrap());
    for _ in 1..components {
        assert!(m.public_inbox_continuation_ready());
        assert_eq!(inbox_state(m, f.slot), 0);
        assert!(m
            .continue_public_inbox_until(&f.f.wallet, f.f.now, end)
            .unwrap());
    }
    assert!(!m.public_inbox_continuation_ready());
    assert!(!m
        .continue_public_inbox_until(&f.f.wallet, f.f.now, end)
        .unwrap());
    assert_eq!(m.ledger.fixed_test_journal().journal_bytes(), original);
    assert_eq!(f.f.history.lock().unwrap().ordinary_steps, events);
    assert_eq!(inbox_state(m, f.slot), 0);
    assert!(m.ledger.exact_authorization(&f.f.txid).unwrap().is_none());
    // Evict the cache: the completed proof belongs to this original owner.
    m.fixed_manifest_cache = Default::default();
    assert!(!m.fixed_progress_inbox(&f.f.wallet, f.f.now).unwrap());
    assert!(m.storage_pending());
    drain_storage(m).unwrap();
    assert!(reduce_approval(m, &f.f.wallet, f.f.now, f.slot).unwrap());
    assert_eq!(inbox_state(m, f.slot), 1);
    assert!(capture.entries().is_empty());
}

#[test]
fn retained_inbox_approval_requires_current_wallet_before_adoption() {
    let mut f = restored(false);
    let m = &mut f.f.members[1];
    let original = m.ledger.fixed_test_journal().journal_bytes();
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    assert!(!m.fixed_progress_inbox(&f.f.wallet, f.f.now).unwrap());
    let end = crate::elapsed::Deadline::after(Duration::from_secs(30)).unwrap();
    while m.public_inbox_continuation_ready() {
        assert!(m
            .continue_public_inbox_until(&f.f.wallet, f.f.now, end)
            .unwrap());
    }
    // Adoption can no longer resolve the original inputs. No receipt uses
    // the completed proof as a substitute for the current protected facts.
    assert!(m
        .fixed_progress_inbox(&CrashWallet(vec![]), f.f.now)
        .unwrap());
    assert!(m.fixed_inbox_check.is_none());
    assert_eq!(m.ledger.fixed_test_journal().journal_bytes(), original);
    assert_ne!(inbox_state(m, f.slot), 1);
    assert!(capture.entries().is_empty());
}

#[test]
fn retained_inbox_approval_refuses_missing_or_changed_seals_before_and_after_verification() {
    for verified in [false, true] {
        for missing in [false, true] {
            let mut f = restored(false);
            let m = &mut f.f.members[1];
            let journal = m.ledger.fixed_test_journal().journal_bytes();
            let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
            assert!(!m.fixed_progress_inbox(&f.f.wallet, f.f.now).unwrap());
            assert!(m.public_inbox_continuation_ready());
            let end = crate::elapsed::Deadline::after(Duration::from_secs(30)).unwrap();
            if verified {
                while m.public_inbox_continuation_ready() {
                    assert!(m
                        .continue_public_inbox_until(&f.f.wallet, f.f.now, end)
                        .unwrap());
                }
            }
            let db = m.ledger.connection();
            if missing {
                assert!(
                    db.execute(
                        "DELETE FROM fixed_inbox_parts WHERE slot=?1",
                        [f.slot.as_slice()]
                    )
                    .unwrap()
                        > 0
                );
            } else {
                let mut seal = m.ledger.fixed_read_object(f.slot).unwrap().originals[0].clone();
                seal[0] ^= 1;
                assert_eq!(
                    db.execute(
                        "UPDATE fixed_inbox_parts SET seal=?2 WHERE slot=?1 AND part=0",
                        rusqlite::params![f.slot.as_slice(), seal]
                    )
                    .unwrap(),
                    1
                );
            }
            let result = if verified {
                m.fixed_progress_inbox(&f.f.wallet, f.f.now)
            } else {
                m.continue_public_inbox_until(&f.f.wallet, f.f.now, end)
            };
            if missing {
                assert!(result.unwrap());
            } else {
                assert!(matches!(
                    result,
                    Err(SpendError::Store(LedgerError::ContextMismatch))
                ));
            }
            assert!(m.fixed_inbox_check.is_none());
            let rows: u8 = m
                .ledger
                .connection()
                .query_row(
                    "SELECT COUNT(*) FROM fixed_inbox_slots WHERE slot=?1",
                    [f.slot.as_slice()],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(rows, u8::from(!missing));
            if !missing {
                assert_eq!(inbox_state(m, f.slot), 0);
            }
            assert_eq!(m.ledger.fixed_test_journal().journal_bytes(), journal);
            assert!(m.ledger.exact_authorization(&f.f.txid).unwrap().is_none());
            assert!(capture.entries().is_empty());
        }
    }
}

fn restored_two_inputs(musig: bool) -> Fixture<CrashWallet> {
    two_input_fixture(if musig {
        setup_mode(true)
    } else {
        setup_threshold(3)
    })
}

fn two_input_fixture(setup: (Vec<Member>, Vec<StoreLayout>, Wallet, Psbt)) -> Fixture<CrashWallet> {
    let supplying_members = setup.0.len();
    two_input_fixture_with_suppliers(setup, supplying_members)
}

fn two_input_fixture_with_suppliers(
    (members, layouts, wallet, mut psbt): (Vec<Member>, Vec<StoreLayout>, Wallet, Psbt),
    supplying_members: usize,
) -> Fixture<CrashWallet> {
    // Two distinct outpoints pay the same owned script. Keep the original fee.
    let mut second = wallet.0.clone();
    second.outpoint.vout += 1;
    let mut input = psbt.unsigned_tx.input[0].clone();
    input.previous_output = second.outpoint;
    psbt.unsigned_tx.input.push(input);
    psbt.inputs.push(psbt.inputs[0].clone());
    psbt.unsigned_tx.output[0].value += second.txout.value;
    let wallet = CrashWallet(vec![wallet.0, second]);
    let fixture = approval_fixture_with_suppliers(
        (members, layouts, wallet, psbt),
        None,
        12,
        supplying_members,
    );
    restored_fixture(fixture, false)
}

#[test]
fn retained_inbox_approval_restarts_from_the_original_two_input_vector_in_both_schemes() {
    for musig in [true, false] {
        let mut f = restored_two_inputs(musig);
        let m = &mut f.f.members[1];
        let original = m.ledger.fixed_read_object(f.slot).unwrap();
        let body = crate::motion::sign_protocol::Approval::decode(&original.body).unwrap();
        assert!(body.contributions.iter().all(|c| c.partials.len() == 2));
        let components: usize = body.contributions.iter().map(|c| c.partials.len()).sum();
        assert_eq!(components, if musig { 2 } else { 6 });
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let journal = m.ledger.fixed_test_journal().journal_bytes();
        let end = crate::elapsed::Deadline::after(Duration::from_secs(30)).unwrap();
        for after_complete in [false, true] {
            assert!(!m.fixed_progress_inbox(&f.f.wallet, f.f.now).unwrap());
            assert!(m.public_inbox_continuation_ready());
            if after_complete {
                let mut steps = 0;
                while m.public_inbox_continuation_ready() {
                    assert!(end.remaining().is_ok());
                    assert!(m
                        .continue_public_inbox_until(&f.f.wallet, f.f.now, end)
                        .unwrap());
                    assert_eq!(inbox_state(m, f.slot), 0);
                    assert_eq!(m.ledger.fixed_test_journal().journal_bytes(), journal);
                    steps += 1;
                }
                assert!(steps >= components - 1);
            }
            restart(
                m,
                &StoreLayout::beside(&f.backup, "member"),
                "public-approval",
            );
            assert!(!m
                .continue_public_inbox_until(&f.f.wallet, f.f.now, end)
                .unwrap());
            assert!(m.ledger.fixed_read_object(f.slot).unwrap() == original);
            assert_eq!(inbox_state(m, f.slot), 0);
            assert_eq!(m.ledger.fixed_test_journal().journal_bytes(), journal);
        }
        // After the second reopen the ordinary member driver must select the
        // original again and later adopt the finished proof. The host's public
        // hint can only advance an already selected verification component.
        let until = crate::elapsed::Deadline::after(Duration::from_secs(20)).unwrap();
        while !m.public_inbox_continuation_ready() {
            assert!(
                until.remaining().is_ok(),
                "normal drive did not select the original"
            );
            m.drive_once_until(&f.f.wallet, &At, f.f.now, until)
                .unwrap();
            run_receive(m, &f.f.wallet).unwrap();
        }
        let before_steps = f.f.history.lock().unwrap().ordinary_steps;
        let mut steps = 0;
        while m.public_inbox_continuation_ready() {
            assert!(until.remaining().is_ok());
            assert!(m
                .continue_public_inbox_until(&f.f.wallet, f.f.now, until)
                .unwrap());
            assert_eq!(inbox_state(m, f.slot), 0);
            assert_eq!(m.ledger.fixed_test_journal().journal_bytes(), journal);
            steps += 1;
        }
        assert!(steps >= components - 1);
        assert_eq!(f.f.history.lock().unwrap().ordinary_steps, before_steps);
        assert_eq!(inbox_state(m, f.slot), 0);
        assert_eq!(m.ledger.fixed_test_journal().journal_bytes(), journal);
        while inbox_state(m, f.slot) == 0 {
            assert!(
                until.remaining().is_ok(),
                "normal drive did not adopt the original"
            );
            m.drive_once_until(&f.f.wallet, &At, f.f.now, until)
                .unwrap();
            run_receive(m, &f.f.wallet).unwrap();
            if m.storage_pending() {
                drain_storage(m).unwrap();
            }
        }
        assert_eq!(inbox_state(m, f.slot), 1);
        assert!(capture.entries().is_empty());
    }
}

#[test]
fn retained_completion_requires_current_wallet_and_original_after_the_last_input() {
    enum FinalTurn {
        Adopt,
        LoseOrigin,
        LoseWallet,
        Reopen,
    }
    for last in [
        FinalTurn::Adopt,
        FinalTurn::LoseOrigin,
        FinalTurn::LoseWallet,
        FinalTurn::Reopen,
    ] {
        let mut f = restored_two_inputs(true);
        let m = &mut f.f.members[1];
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let original = m.ledger.fixed_read_object(f.slot).unwrap();
        let approval = crate::motion::sign_protocol::Approval::decode(&original.body).unwrap();
        let proof = f
            .checked
            .verify_approval(approval, original.author)
            .unwrap();
        let expected = f
            .checked
            .complete(&[proof])
            .unwrap()
            .unwrap()
            .psbt()
            .serialize();
        assert!(!reduce_approval(m, &f.f.wallet, f.f.now, f.slot).unwrap());
        drain_storage(m).unwrap();
        assert!(!reduce_approval(m, &f.f.wallet, f.f.now, f.slot).unwrap());
        assert_eq!(inbox_state(m, f.slot), 0);
        assert!(m.fixed_inbox_check.is_none() && m.public_inbox_continuation_ready());
        let journal = m.ledger.fixed_test_journal().journal_bytes();
        let events = f.f.history.lock().unwrap().ordinary_steps;
        let end = crate::elapsed::Deadline::after(Duration::from_secs(30)).unwrap();
        assert!(!m
            .continue_public_inbox_until(
                &f.f.wallet,
                f.f.now,
                crate::elapsed::Deadline::expired()
            )
            .unwrap());
        assert!(m
            .continue_public_inbox_until(&f.f.wallet, f.f.now, end)
            .unwrap());
        assert!(!m.public_inbox_continuation_ready());
        assert!(!m
            .continue_public_inbox_until(&f.f.wallet, f.f.now, end)
            .unwrap());
        assert_eq!(f.f.history.lock().unwrap().ordinary_steps, events);
        assert_eq!(m.ledger.fixed_test_journal().journal_bytes(), journal);
        let has_completion = |m: &Member| {
            m.ledger
                .fixed_payment(&f.f.txid)
                .unwrap()
                .is_some_and(|row| row.completion.is_some())
        };
        assert!(!has_completion(m));
        match last {
            FinalTurn::Adopt => {
                // Evict the manifest cache before rereading the original.
                m.fixed_manifest_cache = Default::default();
                while !has_completion(m) {
                    assert!(end.remaining().is_ok());
                    m.drive_once_until(&f.f.wallet, &At, f.f.now, end).unwrap();
                    run_receive(m, &f.f.wallet).unwrap();
                }
                assert_eq!(inbox_state(m, f.slot), 1);
                let Payload::PsbtWithTerms { psbt, .. } =
                    m.ledger.fixed_completion_payload(&f.f.txid).unwrap()
                else {
                    panic!("original completion")
                };
                assert_eq!(psbt, expected);
            }
            FinalTurn::LoseOrigin => {
                let db = m.ledger.connection();
                let mut seal = original.originals[0].clone();
                seal[0] ^= 1;
                assert_eq!(
                    db.execute(
                        "UPDATE fixed_inbox_parts SET seal=?2 WHERE slot=?1 AND part=0",
                        rusqlite::params![f.slot.as_slice(), seal]
                    )
                    .unwrap(),
                    1
                );
                assert!(m.fixed_progress_inbox(&f.f.wallet, f.f.now).unwrap());
                assert!(!has_completion(m));
            }
            FinalTurn::LoseWallet => {
                assert!(m
                    .fixed_progress_inbox(&CrashWallet(vec![]), f.f.now)
                    .unwrap());
                assert!(!has_completion(m));
                assert!(m.tally.as_ref().unwrap().aggregation.is_none());
            }
            FinalTurn::Reopen => {
                m.tally.as_mut().unwrap().disconnect();
                restart(
                    m,
                    &StoreLayout::beside(&f.backup, "member"),
                    "public-completion",
                );
                assert!(m.tally.as_ref().unwrap().aggregation.is_none());
                assert!(!m
                    .continue_public_inbox_until(&f.f.wallet, f.f.now, end)
                    .unwrap());
                assert!(!has_completion(m));
                assert_eq!(inbox_state(m, f.slot), 0);
                while !has_completion(m) {
                    assert!(end.remaining().is_ok());
                    m.drive_once_until(&f.f.wallet, &At, f.f.now, end).unwrap();
                    run_receive(m, &f.f.wallet).unwrap();
                    if m.storage_pending() {
                        drain_storage(m).unwrap();
                    }
                }
                assert_eq!(inbox_state(m, f.slot), 1);
                assert!(has_completion(m));
            }
        }
        assert!(capture.entries().is_empty());
    }
}

#[test]
fn retained_completion_never_signing_observer_reopens_with_a_durable_trigger() {
    let mut f = two_input_fixture(setup_quorum(2, 3));
    let original = f.f.members[1].ledger.fixed_read_object(f.slot).unwrap();
    let bob = &mut f.f.members[1];
    let replacement = crate::envelope::build::build_seal(
        &bob.stream,
        &bob.seal,
        &Payload::FixedSigning {
            wallet_id: bob.identity.wallet_id,
            unsigned_txid: f.f.txid,
            body: original.body.clone(),
        },
        &bob.identity.wallet_id,
        f.f.now + 1,
        &mut bob.runtime,
    )
    .unwrap();
    assert_ne!(replacement, original.originals[0]);
    let observer = &mut f.f.members[2];
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let id = f.checked.id();
    let txid = f.f.txid;
    for _ in 0..100 {
        if observer
            .fixed_held_sessions(&f.f.wallet, &txid)
            .unwrap()
            .iter()
            .any(|c| c.id() == id)
        {
            break;
        }
        f.f.now += 1;
        tick(observer, &f.f.wallet, &f.f.history, Some(txid), f.f.now);
    }
    let checked = observer
        .fixed_held_sessions(&f.f.wallet, &txid)
        .unwrap()
        .into_iter()
        .find(|c| c.id() == id)
        .expect("observer received Alice's original manifest");
    assert!(observer
        .ledger
        .exact_authorization(&txid)
        .unwrap()
        .is_none());
    assert!(observer
        .ledger
        .fixed_session_approvals(&txid, id)
        .unwrap()
        .is_empty());
    let owners: Vec<_> = observer.joins.values().map(|(key, _)| *key).collect();
    let table = Table {
        wallet: observer.identity.wallet_id,
        configuration: checked.profile().configuration,
        scheme: observer.fixed_scheme().unwrap(),
        owners: &owners,
        local: Some(2),
    };
    let opened =
        crate::envelope::open::open_seal(&observer.stream, &table.wallet, &original.originals[0])
            .unwrap();
    let candidate = Candidate::prepare(&opened, &table).unwrap().unwrap();
    observer.ledger.fixed_intake(candidate, 3, f.f.now).unwrap();
    let slot = observer.ledger.fixed_session_approvals(&txid, id).unwrap()[0];
    let approval = crate::motion::sign_protocol::Approval::decode(&original.body).unwrap();
    let expected = checked
        .complete(&[checked.verify_approval(approval, 1).unwrap()])
        .unwrap()
        .unwrap()
        .psbt()
        .serialize();
    observer.frost_share = None;
    observer.clear_tally_chain();
    assert!(!reduce_approval(observer, &f.f.wallet, f.f.now, slot).unwrap());
    assert!(observer.fixed_inbox_check.is_none() && observer.public_inbox_continuation_ready());
    let end = crate::elapsed::Deadline::after(Duration::from_secs(30)).unwrap();
    assert!(observer
        .continue_public_inbox_until(&f.f.wallet, f.f.now, end)
        .unwrap());
    assert!(!observer.public_inbox_continuation_ready());
    assert_eq!(inbox_state(observer, slot), 0);
    assert!(observer
        .ledger
        .exact_authorization(&txid)
        .unwrap()
        .is_none());
    assert!(observer
        .ledger
        .fixed_pending_payment(None)
        .unwrap()
        .is_none());
    // Even another authentic wrapper of the same public contribution must
    // start a new input vector. No result from the displaced wrapper is saved.
    let db = observer.ledger.connection();
    assert_eq!(
        db.execute(
            "UPDATE fixed_inbox_parts SET seal=?2 WHERE slot=?1 AND part=0",
            rusqlite::params![slot.as_slice(), replacement],
        )
        .unwrap(),
        1
    );
    observer
        .ledger
        .fixed_read_object(slot)
        .unwrap()
        .verify_origins(&observer.stream, &table)
        .unwrap();
    assert!(!observer.fixed_progress_inbox(&f.f.wallet, f.f.now).unwrap());
    assert!(observer.public_inbox_continuation_ready());
    assert!(observer
        .ledger
        .fixed_payment(&txid)
        .unwrap()
        .is_none_or(|p| p.completion.is_none()));
    assert!(observer
        .continue_public_inbox_until(&f.f.wallet, f.f.now, end)
        .unwrap());
    assert!(!observer.public_inbox_continuation_ready());
    observer.tally.as_mut().unwrap().disconnect();
    restart(observer, &f.f.layouts[2], "observer-completion");
    assert!(!observer
        .continue_public_inbox_until(&f.f.wallet, f.f.now, end)
        .unwrap());
    assert_eq!(inbox_state(observer, slot), 0);
    while observer
        .ledger
        .fixed_payment(&txid)
        .unwrap()
        .is_none_or(|p| p.completion.is_none())
    {
        assert!(
            end.remaining().is_ok(),
            "an observer without any signing work must resume its original"
        );
        observer
            .drive_once_until(&f.f.wallet, &At, f.f.now, end)
            .unwrap();
        run_receive(observer, &f.f.wallet).unwrap();
        if observer.storage_pending() {
            drain_storage(observer).unwrap();
        }
    }
    assert_eq!(inbox_state(observer, slot), 1);
    let Payload::PsbtWithTerms { psbt, .. } =
        observer.ledger.fixed_completion_payload(&txid).unwrap()
    else {
        panic!("original completion")
    };
    assert_eq!(psbt, expected);
    assert!(observer
        .ledger
        .exact_authorization(&txid)
        .unwrap()
        .is_none());
    assert!(capture.entries().is_empty());
}

#[path = "tally_retired_contribution_tests.rs"]
mod retired_contribution_tests;

#[path = "tally_held_read_tests.rs"]
mod held_read_tests;

#[path = "tally_repair_approval_tests.rs"]
mod repair_approval_tests;

#[path = "tally_inbox_original_tests.rs"]
mod inbox_original_tests;
