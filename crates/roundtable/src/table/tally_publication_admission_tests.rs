//! Publication backpressure must retain the exact committed checkpoint and flight.
use super::*;

fn publications(link: &Link) -> usize {
    link.sent
        .lock()
        .unwrap()
        .iter()
        .filter(|v| v[0] == "EVENT")
        .count()
}

#[test]
fn tally_publication_admission_waits_without_republishing_or_renewing() {
    for mode in [Mode::FreshSupply, Mode::ExistingResources] {
        let f = Fixture::new();
        let root = Root::new();
        let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
        let mut writer = Writer::new([90; 32], Authority::adopted()).unwrap();
        let mut entropy = Random(40);
        let mut e = writer
            .begin(
                f.config(mode),
                &ledger,
                f.links(true, Fault::None),
                &mut entropy,
            )
            .unwrap();
        assert_eq!(
            f.drive(&mut e, &mut ledger, Progress::Recovered, &mut entropy),
            Ok(true)
        );
        assert!(e.routes.len() > 1);
        e.routes[1]
            .link
            .publication_ready
            .store(false, Ordering::Release);
        let original = f.next(&e, true);
        let id = original.id();
        let bytes = original.event().to_vec();
        let attempt = e.attempt();
        let runtime = e.runtime();
        let expires = e.expires;
        e.publish(&mut ledger, original)
            .expect("a busy writer is not a closed exchange");
        for _ in 0..5 {
            assert_eq!(
                e.step(
                    &mut ledger,
                    &f.publisher,
                    u64::from(f.state.timestamp),
                    &mut entropy
                ),
                Ok(Progress::Waiting)
            );
            assert!(e.current());
            assert!(e.phase == Phase::Publishing);
            assert_eq!(
                (e.attempt(), e.runtime(), e.expires),
                (attempt, runtime, expires)
            );
            assert_eq!(e.intended.as_ref().unwrap().id(), id);
            assert!(e.routes[1].permit.is_none());
            assert_eq!(publications(&e.routes[1].link), 0);
            for (i, route) in e.routes.iter().enumerate().filter(|(i, _)| *i != 1) {
                assert_eq!(publications(&route.link), 1, "route {i}");
                assert_eq!(route.link.publication_offers.load(Ordering::Relaxed), 1);
            }
            let slot = ledger.tally_checkpoint_slot(f.scope()).unwrap();
            assert_eq!(slot.prepared.unwrap().event(), id);
            assert!(slot.confirmed.is_none());
        }
        assert!(
            e.routes[0].acknowledged,
            "already sent routes must keep draining"
        );
        e.routes[1]
            .link
            .publication_ready
            .store(true, Ordering::Release);
        assert_eq!(
            f.drive(&mut e, &mut ledger, Progress::Confirmed, &mut entropy),
            Ok(true)
        );
        assert_eq!(e.expires, expires);
        for route in &e.routes {
            assert_eq!(publications(&route.link), 1);
            assert_eq!(route.link.published_original.as_ref(), Some(&bytes));
            let permit = route.permit.as_ref().unwrap();
            assert_eq!((permit.event, permit.identity), (id, attempt));
        }
        assert_eq!(e.finish(&mut ledger).unwrap().event(&ledger).unwrap(), id);
    }
}

#[test]
fn tally_publication_admission_never_outlives_original_authority() {
    for stop in [
        "deadline",
        "writer",
        "flight",
        "connection",
        "unstarted-ack",
    ] {
        let f = Fixture::new();
        let root = Root::new();
        let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
        let mut writer = Writer::new([90; 32], Authority::adopted()).unwrap();
        let mut entropy = Random(40);
        let mut e = writer
            .begin(
                f.config(Mode::ExistingResources),
                &ledger,
                f.links(true, Fault::None),
                &mut entropy,
            )
            .unwrap();
        assert_eq!(
            f.drive(&mut e, &mut ledger, Progress::Recovered, &mut entropy),
            Ok(true)
        );
        e.routes[1]
            .link
            .publication_ready
            .store(false, Ordering::Release);
        let original = f.next(&e, true);
        let id = original.id();
        e.publish(&mut ledger, original).unwrap();
        match stop {
            "deadline" => e.expires = crate::elapsed::Deadline::expired(),
            "writer" => e.writer.authority.revoke(),
            "flight" => e.flight.0.revoke(),
            "connection" => e.routes[1].link.authority.revoke(),
            "unstarted-ack" => {
                e.routes[1]
                    .link
                    .push(json!(["OK", event::lower_hex(&id), true, ""]))
            }
            _ => unreachable!(),
        }
        e.routes[1]
            .link
            .publication_ready
            .store(true, Ordering::Release);
        assert!(
            e.step(
                &mut ledger,
                &f.publisher,
                u64::from(f.state.timestamp),
                &mut entropy
            )
            .is_err(),
            "{stop}"
        );
        assert_eq!(publications(&e.routes[1].link), 0, "{stop}");
        assert!(e.finish(&mut ledger).is_err(), "{stop}");
        assert!(ledger
            .tally_checkpoint_slot(f.scope())
            .unwrap()
            .confirmed
            .is_none());
    }
}

#[test]
fn tally_publication_admission_never_reoffers_an_already_submitted_write() {
    let f = Fixture::new();
    let root = Root::new();
    let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    let mut writer = Writer::new([90; 32], Authority::adopted()).unwrap();
    let mut entropy = Random(40);
    let mut e = writer
        .begin(
            f.config(Mode::ExistingResources),
            &ledger,
            f.links(true, Fault::HoldWrite),
            &mut entropy,
        )
        .unwrap();
    assert_eq!(
        f.drive(&mut e, &mut ledger, Progress::Recovered, &mut entropy),
        Ok(true)
    );
    let original = f.next(&e, true);
    e.publish(&mut ledger, original).unwrap();
    for _ in 0..5 {
        assert_eq!(
            e.step(
                &mut ledger,
                &f.publisher,
                u64::from(f.state.timestamp),
                &mut entropy
            ),
            Ok(Progress::Waiting)
        );
    }
    assert_eq!(
        e.routes[1].permit.as_ref().unwrap().state(),
        crate::socket::hub::WriteState::Submitted
    );
    assert_eq!(
        e.routes[1].link.publication_offers.load(Ordering::Relaxed),
        1
    );
    assert_eq!(publications(&e.routes[1].link), 0);
    e.test_expire_read();
    assert!(e
        .step(
            &mut ledger,
            &f.publisher,
            u64::from(f.state.timestamp),
            &mut entropy
        )
        .is_err());
    assert!(e.finish(&mut ledger).is_err());
}
