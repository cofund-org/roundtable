//! The table courier must not dequeue more work than a bounded application
//! turn can process. Unread frames remain with their original transport owner.
use super::*;

fn fixture(routes: usize) -> (TestCourier, Signer, Random, Vec<Rc<RefCell<Script>>>) {
    let signer = Signer::new();
    let urls: Vec<_> = (1..=routes)
        .map(|n| format!("ws://127.0.0.1:{n}/"))
        .collect();
    let scripts: Vec<_> = (0..routes)
        .map(|_| Rc::new(RefCell::new(Script::default())))
        .collect();
    let mut courier = Courier::new(
        crate::TableStream::new(signer.public()),
        urls,
        NOW - 100,
        Window {
            table_created: NOW - 100,
            backdate_margin: 0,
            now: NOW,
        },
    )
    .unwrap();
    courier
        .enable_scoped_recovery("table", &[9; 32], &[], NOW)
        .unwrap();
    let mut entropy = Random(0);
    for _ in 0..12 {
        drive(&mut courier, &signer, &mut entropy, &scripts);
    }
    assert!(courier
        .stations
        .iter()
        .all(|s| s.lane.as_ref().unwrap().is_open() && s.standing.is_some()));
    assert!(scripts.iter().all(|s| s.borrow().incoming.is_empty()));
    (courier, signer, entropy, scripts)
}
fn drive(
    c: &mut TestCourier,
    s: &Signer,
    e: &mut Random,
    scripts: &[Rc<RefCell<Script>>],
) -> Progress {
    c.pump(
        s,
        &ClockAt(NOW),
        e,
        &mut |url: &str| {
            let port: usize = url
                .trim_end_matches('/')
                .rsplit(':')
                .next()
                .unwrap()
                .parse()
                .unwrap();
            Ok(Async(scripts[port - 1].clone()))
        },
        32,
        Deadline::after(Duration::from_secs(1)),
    )
}
fn enqueue(
    c: &TestCourier,
    s: &Signer,
    scripts: &[Rc<RefCell<Script>>],
    route: usize,
    count: usize,
) -> BTreeSet<[u8; 32]> {
    let subscription = c.stations[route].standing.unwrap();
    (0..count)
        .map(|n| {
            let event = super::super::super::event::mint(
                s,
                crate::ROUNDTABLE_KIND,
                "[]",
                &format!("{route}-{n}"),
                NOW,
            )
            .unwrap();
            scripts[route]
                .borrow_mut()
                .incoming
                .push_back(Ok(LinkStep::Message(
                    format!(
                        "[\"EVENT\",\"{}\",{}]",
                        subscription.as_str(),
                        String::from_utf8(event.event).unwrap()
                    )
                    .into_bytes(),
                )));
            event.id
        })
        .collect()
}

#[test]
fn table_intake_is_bounded_across_routes_without_redownloading_backlog() {
    for routes in [1, 3] {
        let (mut c, s, mut e, scripts) = fixture(routes);
        let expected: BTreeSet<_> = (0..routes)
            .flat_map(|r| enqueue(&c, &s, &scripts, r, 40))
            .collect();
        let requests: Vec<_> = scripts.iter().map(|s| s.borrow().requests.len()).collect();
        let mut handled = BTreeSet::new();
        for _ in 0..64 {
            let p = drive(&mut c, &s, &mut e, &scripts);
            assert!(
                p.admitted.len() <= roundtable_core::runtime::turn::MAX_MESSAGES,
                "courier overfilled the bounded application turn: {}",
                p.admitted.len()
            );
            for event in &p.admitted {
                assert!(handled.insert(event.id), "frame was replayed");
            }
            let checkpoints: Vec<_> = p
                .recovery_pages
                .iter()
                .map(|p| p.resolve(&handled, NOW + 1))
                .collect();
            assert!(checkpoints.iter().all(|cp| cp.state.deferred.is_empty()));
            c.recovery_committed(&checkpoints, &handled);
            assert_eq!(
                scripts
                    .iter()
                    .map(|s| s.borrow().requests.len())
                    .collect::<Vec<_>>(),
                requests
            );
            if handled == expected {
                break;
            }
        }
        assert_eq!(handled, expected);
        assert!(scripts.iter().all(|s| s.borrow().incoming.is_empty()));
    }
}

#[test]
fn quiet_routes_do_not_spend_the_busy_routes_shared_intake_allowance() {
    let (mut c, s, mut e, scripts) = fixture(3);
    enqueue(&c, &s, &scripts, 2, 24);
    c.next_station = 0;
    let p = drive(&mut c, &s, &mut e, &scripts);
    assert_eq!(
        p.admitted.len(),
        roundtable_core::runtime::turn::MAX_MESSAGES
    );
    assert_eq!(scripts[2].borrow().incoming.len(), 16);
    assert!(p.budget_exhausted);
}

#[test]
fn all_quiet_routes_do_not_create_an_immediate_budget_wake() {
    let (mut c, s, mut e, scripts) = fixture(3);
    c.next_station = 0;
    let p = drive(&mut c, &s, &mut e, &scripts);
    assert!(p.admitted.is_empty());
    assert!(
        !p.budget_exhausted,
        "allocated but unused read capacity caused a busy wake"
    );
}

fn credited_backlog(abandon: bool) {
    use crate::socket::hub::{Envelope, PageState};
    let (mut c, s, mut e, scripts) = fixture(1);
    let expected = enqueue(&c, &s, &scripts, 0, 32);
    let raw: Vec<_> = scripts[0]
        .borrow_mut()
        .incoming
        .drain(..)
        .map(|step| match step.unwrap() {
            LinkStep::Message(raw) => raw,
            _ => panic!("expected original queued event"),
        })
        .collect();
    scripts[0].borrow_mut().incoming.extend(
        Envelope::test_page(&raw)
            .into_iter()
            .map(|envelope| Ok(LinkStep::CreditedMessage(envelope))),
    );
    let mut handled = BTreeSet::new();
    let mut original_credit = None;
    for chunk in 0..4 {
        let p = drive(&mut c, &s, &mut e, &scripts);
        assert_eq!(p.admitted.len(), 8);
        assert_eq!(p.transport_credits.len(), 8);
        let original = original_credit.get_or_insert_with(|| p.transport_credits[0].clone());
        assert_eq!(original.page_state(), Some(PageState::Claimed));
        for event in &p.admitted {
            assert!(handled.insert(event.id));
        }
        let checkpoints: Vec<_> = p
            .recovery_pages
            .iter()
            .map(|p| p.resolve(&handled, NOW + 1))
            .collect();
        c.recovery_committed(&checkpoints, &handled);
        for credit in &p.transport_credits {
            credit.committed();
        }
        assert_eq!(scripts[0].borrow().incoming.len(), 32 - 8 * (chunk + 1));
        if chunk < 3 {
            assert_ne!(
                original.page_state(),
                Some(PageState::Committed),
                "one chunk acknowledged the unread original page"
            );
        }
        if abandon {
            assert_eq!(chunk, 0);
            scripts[0].borrow_mut().incoming.clear();
            assert_eq!(original.page_state(), Some(PageState::RetiredIncomplete));
            let (id, owner) = original.page_identity().unwrap();
            assert!(!original.page_committed(id, owner));
            assert_ne!(handled, expected);
            return;
        }
    }
    assert_eq!(handled, expected);
    assert_eq!(
        original_credit.unwrap().page_state(),
        Some(PageState::Committed)
    );
}
#[test]
fn unread_chunks_retain_original_page_credit_until_all_are_committed() {
    credited_backlog(false);
}
#[test]
fn dropping_unread_chunks_retires_the_original_page_without_completion() {
    credited_backlog(true);
}
