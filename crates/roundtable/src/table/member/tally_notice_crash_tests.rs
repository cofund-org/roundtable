//! Public retirement survives loss of the writer after checkpoint confirmation.
use super::*;

#[cfg(any(test, feature = "test-support"))]
#[test]
fn tally_notice_confirmed_writer_death_delivers_without_new_supply_both_schemes() {
    for musig in [false, true] {
        delivery(musig, true);
    }
}

#[cfg(any(test, feature = "test-support"))]
#[test]
fn tally_notice_confirmed_writer_child() {
    let Some(path) = std::env::var_os("ROUNDTABLE_NOTICE_WRITER_ROOT") else {
        return;
    };
    let layout = StoreLayout::beside(std::path::Path::new(&path), "member");
    let (scope, event): (([u8; 32], [u8; 32]), [u8; 32]) =
        serde_json::from_str(&std::env::var("ROUNDTABLE_NOTICE_WRITER_EVENT").unwrap()).unwrap();
    let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    let slot = ledger.tally_checkpoint_slot(scope).unwrap();
    assert_eq!(slot.prepared.as_ref().unwrap().event(), event);
    assert_ne!(slot.confirmed.as_ref().map(|h| h.event()), Some(event));
    let reservation = crate::store::orderings::journal_worker::Reservation::new().unwrap();
    let mut flight = ledger
        .prepare_checkpoint_confirmation(scope, event)
        .unwrap()
        .dispatch(reservation);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let std::task::Poll::Ready(value) = flight.poll_complete(&mut ledger) {
            value.unwrap();
            break;
        }
        assert!(
            Instant::now() < deadline,
            "confirmation worker did not finish"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    panic!("the confirmation cut must kill the writer before ordinary dispatch");
}

fn confirm_in_dying_writer(
    member: &mut Member,
    layout: &StoreLayout,
    scope: ([u8; 32], [u8; 32]),
    event: [u8; 32],
) {
    use std::os::unix::process::ExitStatusExt;
    let root = layout.database.parent().unwrap();
    let spare = Ledger::open(&StoreLayout::beside(root, "notice-spare"), &mut OsEntropy).unwrap();
    drop(std::mem::replace(&mut member.ledger, spare));
    let test = concat!(module_path!(), "::tally_notice_confirmed_writer_child");
    let test = test.split_once("::").unwrap().1;
    let cut = crate::table::cut::Cut::TallyCheckpointConfirmed;
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture"])
        .env("ROUNDTABLE_NOTICE_WRITER_ROOT", root)
        .env(
            "ROUNDTABLE_NOTICE_WRITER_EVENT",
            serde_json::to_string(&(scope, event)).unwrap(),
        )
        .env(crate::table::cut::Cut::VARIABLE, cut.name())
        .status()
        .unwrap();
    assert_eq!(
        status.signal(),
        Some(9),
        "writer must die at the durable confirmation"
    );
}

pub(super) fn delivery(musig: bool, crash: bool) {
    use crate::motion::{
        tally_readiness::{Reason, Resource},
        tally_witness,
    };
    let mut f = approval_fixture_mode(musig, None);
    let (retiring, observer) = if musig { (1usize, 0usize) } else { (2, 1) };
    let seat = retiring as u8;
    let checked = f.members[observer]
        .fixed_held_session(&f.wallet, &f.txid)
        .unwrap()
        .unwrap();
    let offer = checked
        .manifest()
        .offers
        .iter()
        .find_map(|o| match o {
            crate::motion::sign_protocol::ManifestOffer::Tally(o) if o.header.owner == seat => {
                Some(o.clone())
            }
            _ => None,
        })
        .unwrap();
    let id = offer.header.id().unwrap();
    let groups: Vec<_> = checked
        .manifest()
        .groups
        .iter()
        .filter(|g| g.mask & (1 << seat) != 0)
        .map(|g| g.mask)
        .collect();
    let plan = checked.plan(seat, &groups).unwrap();
    let handle: [u8; 16] = id[..16].try_into().unwrap();
    let mask = checked.manifest().own_claims(seat, &groups).unwrap()[&handle];
    assert_ne!(mask, 0);
    if !musig {
        assert!(
            f.members[retiring]
                .ledger
                .motion(&f.txid)
                .unwrap()
                .is_none(),
            "the FROST owner did not see the proposal that named its window"
        );
    }
    let policy = f.members[retiring].ledger.tally_policy().unwrap().unwrap();
    let marker = crate::table::nonce_marker::installed().unwrap();
    let owner = crate::table::tally_supply::Owner::new(&mut OsEntropy).unwrap();
    owner
        .retire(&mut f.members[retiring].ledger, marker.as_ref(), id)
        .unwrap();
    let checkpoint = owner
        .next_checkpoint(
            &f.members[retiring].ledger,
            &policy,
            seat,
            &[],
            (f.now + 1) as u32,
            &mut OsEntropy,
        )
        .unwrap();
    let event = crate::envelope::tally::build_original(
        &f.members[retiring].stream,
        &policy,
        seat,
        &f.members[retiring].seal,
        &f.members[retiring].publisher,
        &checkpoint,
        &mut OsEntropy,
    )
    .unwrap();
    let original = crate::envelope::tally::open_original(
        &event.event,
        &f.members[retiring].stream,
        &policy,
        seat,
        f.members[retiring].publisher.public(),
        crate::socket::event::Window {
            table_created: 1,
            backdate_margin: 0,
            now: f.now + 1,
        },
    )
    .unwrap();
    f.members[retiring]
        .ledger
        .prepare_tally_checkpoint(&original)
        .unwrap();
    let scope = (policy.id().unwrap(), policy.roster[retiring].0);
    let generation = f.members[retiring]
        .ledger
        .nonce_windows()
        .unwrap()
        .last_generation;
    let before = f.history.lock().unwrap().events.clone();
    if crash {
        confirm_in_dying_writer(
            &mut f.members[retiring],
            &f.layouts[retiring],
            scope,
            original.id(),
        );
    } else {
        f.members[retiring]
            .ledger
            .record_tally_confirmation(scope, original.id())
            .unwrap();
    }
    restart(
        &mut f.members[retiring],
        &f.layouts[retiring],
        "retirement-notice",
    );
    let ledger = &f.members[retiring].ledger;
    let slot = ledger.tally_checkpoint_slot(scope).unwrap();
    let confirmed = slot
        .confirmed
        .expect("reopen must recover the confirmed omission");
    assert_eq!(confirmed.event(), original.id());
    assert_eq!(confirmed.checkpoint().unwrap(), checkpoint);
    assert!(checkpoint.windows.iter().all(|w| w.header != id));
    let notice = ledger.tally_supply().unwrap().notices.remove(&id).unwrap();
    assert_eq!(notice.retirement, confirmed);
    assert!(notice
        .activation
        .checkpoint()
        .unwrap()
        .windows
        .iter()
        .any(|w| w.header == id));
    assert!(
        ledger.owed_tally_notices().unwrap().is_empty(),
        "no notice was dispatched or queued before death"
    );
    assert_eq!(f.history.lock().unwrap().events, before);
    f.members[retiring].tally = Some(crate::table::member::tally::State::new(policy.clone()));
    f.members[retiring].set_transport_authority(Authority::adopted());
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let mut complete = false;
    for _ in 0..60 {
        f.now += 1;
        f.history
            .lock()
            .unwrap()
            .time
            .store(f.now, Ordering::Relaxed);
        // No call to sample(): notification is public work and must not need
        // nonce-domain custody, fresh supply or private chain-entry permission.
        f.members[retiring]
            .drive_test_complete(&f.wallet, &At, f.now)
            .unwrap();
        tick(
            &mut f.members[observer],
            &f.wallet,
            &f.history,
            Some(f.txid),
            f.now,
        );
        let (_, heads) = f.members[observer]
            .ledger
            .tally_session_heads(&policy, &f.members[observer].stream, seat)
            .unwrap();
        if tally_witness::resource(
            &policy,
            &offer.header,
            mask,
            checked.id(),
            plan.id().unwrap(),
            &heads,
        )
        .unwrap()
            == Resource::Unavailable(Reason::Retired)
            && !f.members[retiring]
                .ledger
                .tally_supply()
                .unwrap()
                .notices
                .contains_key(&id)
        {
            complete = true;
            break;
        }
    }
    assert!(
        complete,
        "retirement-only evidence did not reach the active observer"
    );
    assert_eq!(
        f.members[retiring]
            .ledger
            .nonce_windows()
            .unwrap()
            .last_generation,
        generation
    );
    assert!(capture.entries().is_empty());
    assert!(f.members[retiring]
        .ledger
        .exact_authorization(&f.txid)
        .unwrap()
        .is_none());
    if !musig {
        assert!(f.members[observer]
            .ledger
            .exact_authorization(&f.txid)
            .unwrap()
            .is_none());
    }
    let history = f.history.lock().unwrap();
    let delivered = history
        .events
        .iter()
        .filter(|(event, _)| !before.contains_key(*event))
        .filter_map(|(_, value)| {
            let opened = crate::envelope::open::open_wrap(
                &f.members[observer].stream,
                &policy.wallet,
                value["content"].as_str()?,
            )
            .ok()?;
            let crate::envelope::payload::Payload::FixedSigning {
                wallet_id,
                unsigned_txid,
                body,
            } = opened.payload
            else {
                return None;
            };
            if wallet_id != policy.wallet
                || unsigned_txid != Txid::all_zeros()
                || opened.author.serialize() != policy.roster[retiring].0
            {
                return None;
            }
            let proof = crate::motion::sign_protocol::decode_checkpoint(&body).ok()?;
            (!value["tags"].as_array()?.iter().any(|tag| tag[0] == "c")
                && proof == checkpoint
                && opened.seal_json == original.seal())
            .then(|| value["id"].as_str().unwrap().to_owned())
        })
        .collect::<Vec<_>>();
    assert!(
        !delivered.is_empty(),
        "the unchanged original owner seal must reach the ordinary table"
    );
    drop(history);
    eprintln!(
        "Retirement-only recovery: {}",
        serde_json::json!({
            "crash":crash,"scheme":if musig {"musig2"}else{"frost"},"original_txid":f.txid,
            "manifest":checked.id(),"owner":seat,"observer":observer,"claim":mask,
            "confirmed_event":original.id(),"generation":generation,"ordinary_events":delivered,
        })
    );
    drop(f.members);
    for l in f.layouts {
        std::fs::remove_dir_all(l.database.parent().unwrap()).unwrap();
    }
}
