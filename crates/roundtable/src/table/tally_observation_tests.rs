use super::*;
use crate::socket::hub::{Envelope, MemoryCredit, PageState};
use crate::store::orderings::journal_worker::Reservation;
use std::task::Poll;

fn credit_first(exchange: &mut Exchange<Link>) -> MemoryCredit {
    let incoming = &mut exchange.routes[0].link.incoming;
    let selected = incoming
        .iter()
        .enumerate()
        .filter_map(|(at, item)| match item {
            LinkStep::Message(bytes)
                if matches!(
                    grammar::parse(bytes),
                    Ok(RelayMessage::Event { .. } | RelayMessage::Eose(_))
                ) =>
            {
                Some((at, bytes.clone()))
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(selected.len(), 2, "one real EVENT and its queued EOSE");
    let bytes = selected
        .iter()
        .map(|(_, bytes)| bytes.clone())
        .collect::<Vec<_>>();
    let envelopes = Envelope::test_page(&bytes);
    let credit = envelopes[0].clone().into_credit();
    for ((at, _), envelope) in selected.into_iter().zip(envelopes) {
        incoming[at] = LinkStep::CreditedMessage(envelope);
    }
    credit
}

fn begin(f: &Fixture, ledger: &Ledger, entropy: &mut Random) -> Exchange<Link> {
    Writer::new([90; 32], Authority::adopted())
        .unwrap()
        .begin(
            f.config(Mode::ExistingResources),
            ledger,
            f.links(true, Fault::None),
            entropy,
        )
        .unwrap()
}
fn received(
    f: &Fixture,
    exchange: &mut Exchange<Link>,
    ledger: &mut Ledger,
    entropy: &mut Random,
) -> ObservationFlight {
    for _ in 0..20 {
        match exchange
            .step_owned(ledger, &f.publisher, u64::from(f.state.timestamp), entropy)
            .unwrap()
        {
            Turn::Observation(flight) => return flight,
            Turn::Peer(_) => panic!("own-owner fixture cannot dispatch peer inventory"),
            Turn::Progress(Progress::Waiting) => {}
            Turn::Progress(other) => panic!("observation was not retained: {other:?}"),
        }
    }
    panic!("no received checkpoint write");
}
fn complete(flight: &mut ObservationFlight, ledger: &mut Ledger) -> Result<(), LedgerError> {
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        match flight.poll(ledger) {
            Poll::Ready(result) => return result,
            Poll::Pending => {
                assert!(Instant::now() < until);
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
}

#[test]
fn tally_observation_credit_and_route_wait_for_the_original_receipt() {
    let f = Fixture::new();
    let root = Root::new();
    let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    let mut entropy = Random(40);
    let mut exchange = begin(&f, &ledger, &mut entropy);
    let credit = credit_first(&mut exchange);
    let deadline = exchange.expires;
    let (lane, observed, release) = Reservation::gated();
    exchange.test_observation_lane(lane);
    let mut flight = received(&f, &mut exchange, &mut ledger, &mut entropy);
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    let accounted = (
        exchange.received,
        exchange.messages,
        exchange.requests.len(),
    );
    let queued = exchange
        .routes
        .iter()
        .map(|r| r.link.incoming.len())
        .collect::<Vec<_>>();
    for _ in 0..20 {
        assert!(flight.poll(&mut ledger).is_pending());
        assert_eq!(credit.page_state(), Some(PageState::Claimed));
        assert!(exchange
            .routes
            .iter()
            .all(|r| r.result.is_none() && !r.done));
        assert_eq!(
            (
                exchange.received,
                exchange.messages,
                exchange.requests.len()
            ),
            accounted
        );
        assert_eq!(
            exchange
                .routes
                .iter()
                .map(|r| r.link.incoming.len())
                .collect::<Vec<_>>(),
            queued
        );
        assert_eq!(exchange.expires, deadline);
        assert_eq!(ledger.ensure_usable(), Err(LedgerError::Pending));
    }
    release.send(()).unwrap();
    complete(&mut flight, &mut ledger).unwrap();
    assert_eq!(
        credit.page_state(),
        Some(PageState::Claimed),
        "receipt alone is not live response completion"
    );
    assert_eq!(exchange.resume_observation(&ledger).unwrap(), Some(0));
    assert_eq!(
        credit.page_state(),
        Some(PageState::Claimed),
        "EOSE credit is still queued"
    );
    assert_eq!(
        (
            exchange.received,
            exchange.messages,
            exchange.requests.len()
        ),
        accounted
    );
    assert!(
        !exchange.routes[0].done,
        "queued EOSE must still be processed"
    );
    assert_eq!(
        f.drive(
            &mut exchange,
            &mut ledger,
            Progress::Recovered,
            &mut entropy
        ),
        Ok(true)
    );
    assert_eq!(credit.page_state(), Some(PageState::Committed));
    assert!(ledger
        .tally_checkpoint_slot(f.scope())
        .unwrap()
        .confirmed
        .is_none());
}

#[test]
fn tally_observation_late_receipt_preserves_evidence_without_live_read_authority() {
    for stop in [
        "deadline",
        "writer",
        "connection",
        "request",
        "page",
        "drop",
    ] {
        let f = Fixture::new();
        let root = Root::new();
        let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
        let mut entropy = Random(40);
        let mut exchange = begin(&f, &ledger, &mut entropy);
        let credit = credit_first(&mut exchange);
        let (lane, observed, release) = Reservation::gated();
        exchange.test_observation_lane(lane);
        let mut flight = received(&f, &mut exchange, &mut ledger, &mut entropy);
        observed.recv_timeout(Duration::from_secs(2)).unwrap();
        if stop == "deadline" {
            exchange.expires = crate::elapsed::Deadline::expired();
        }
        if stop == "writer" {
            exchange.writer.authority.revoke();
        }
        if stop == "connection" {
            exchange.routes[0].connection.revoke();
        }
        if stop == "request" {
            exchange.routes[0].request = Some(SubscriptionId::from_random([99; 16]));
        }
        if stop == "page" {
            credit.retire_incomplete();
        }
        let mut exchange = if stop == "drop" {
            drop(exchange);
            None
        } else {
            Some(exchange)
        };
        release.send(()).unwrap();
        complete(&mut flight, &mut ledger).unwrap();
        let slot = ledger.tally_checkpoint_slot(f.scope()).unwrap();
        assert_eq!(
            slot.observed.unwrap().event(),
            f.original(&f.state, 10).id()
        );
        assert!(slot.confirmed.is_none());
        if let Some(exchange) = &mut exchange {
            assert!(exchange
                .step_owned(
                    &mut ledger,
                    &f.publisher,
                    u64::from(f.state.timestamp),
                    &mut entropy
                )
                .is_err());
            assert!(exchange.recovered_signing(&ledger).is_err());
        }
        assert_eq!(
            credit.page_state(),
            Some(PageState::RetiredIncomplete),
            "{stop}"
        );
    }
}

#[test]
fn tally_observation_conflict_is_durable_before_credit_is_refused() {
    let f = Fixture::new();
    let root = Root::new();
    let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    ledger
        .prepare_tally_checkpoint(&f.original(&f.state, 1))
        .unwrap();
    let mut entropy = Random(40);
    let mut exchange = begin(&f, &ledger, &mut entropy);
    let credit = credit_first(&mut exchange);
    let (lane, observed, release) = Reservation::gated();
    exchange.test_observation_lane(lane);
    let mut flight = received(&f, &mut exchange, &mut ledger, &mut entropy);
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    assert_eq!(credit.page_state(), Some(PageState::Claimed));
    release.send(()).unwrap();
    assert_eq!(
        complete(&mut flight, &mut ledger),
        Err(LedgerError::ContextMismatch)
    );
    assert!(ledger.tally_checkpoint_hold(f.scope().1).unwrap());
    assert!(exchange
        .step_owned(
            &mut ledger,
            &f.publisher,
            u64::from(f.state.timestamp),
            &mut entropy
        )
        .is_err());
    assert_eq!(credit.page_state(), Some(PageState::RetiredIncomplete));
    drop(exchange);
    drop(ledger);
    let reopened = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    assert!(reopened.tally_checkpoint_hold(f.scope().1).unwrap());
    assert!(reopened
        .tally_checkpoint_slot(f.scope())
        .unwrap()
        .conflict
        .is_some());
}

#[test]
fn tally_observation_failed_write_never_acknowledges_the_received_page() {
    let f = Fixture::new();
    let root = Root::new();
    let layout = root.layout();
    let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    let mut entropy = Random(40);
    let mut exchange = begin(&f, &ledger, &mut entropy);
    let credit = credit_first(&mut exchange);
    let (lane, observed, release) = Reservation::gated();
    exchange.test_observation_lane(lane);
    let mut flight = received(&f, &mut exchange, &mut ledger, &mut entropy);
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    let held = layout.log.with_extension("held");
    std::fs::rename(&layout.log, &held).unwrap();
    release.send(()).unwrap();
    assert_eq!(
        complete(&mut flight, &mut ledger),
        Err(LedgerError::ReopenRequired)
    );
    assert!(exchange
        .step_owned(
            &mut ledger,
            &f.publisher,
            u64::from(f.state.timestamp),
            &mut entropy
        )
        .is_err());
    assert_eq!(credit.page_state(), Some(PageState::RetiredIncomplete));
    std::fs::rename(&held, &layout.log).unwrap();
    drop(exchange);
    drop(ledger);
    let reopened = Ledger::open(&layout, &mut OsEntropy).unwrap();
    assert!(reopened
        .tally_checkpoint_slot(f.scope())
        .unwrap()
        .observed
        .is_none());
}

#[test]
fn tally_observation_capacity_wait_retains_one_uncharged_reply_and_original_deadline() {
    for cancel in [false, true] {
        let f = Fixture::new();
        let root = Root::new();
        let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
        let mut entropy = Random(40);
        let mut exchange = begin(&f, &ledger, &mut entropy);
        let credit = credit_first(&mut exchange);
        let deadline = exchange.expires;
        let mut held = Vec::new();
        let until = Instant::now() + Duration::from_secs(2);
        while held.len() < 4 {
            match Reservation::new() {
                Ok(lane) => held.push(lane),
                Err(LedgerError::Capacity) => {
                    assert!(Instant::now() < until);
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(error) => panic!("worker admission failed: {error:?}"),
            }
        }
        assert!(matches!(Reservation::new(), Err(LedgerError::Capacity)));
        for _ in 0..20 {
            assert!(matches!(
                exchange.step_owned(
                    &mut ledger,
                    &f.publisher,
                    u64::from(f.state.timestamp),
                    &mut entropy
                ),
                Ok(Turn::Progress(Progress::Waiting))
            ));
        }
        assert!(exchange.deferred.is_some());
        assert_eq!(exchange.messages, 0);
        assert_eq!(exchange.received, 0);
        assert_eq!(exchange.expires, deadline);
        assert_eq!(credit.page_state(), Some(PageState::Claimed));
        assert!(ledger
            .tally_checkpoint_slot(f.scope())
            .unwrap()
            .observed
            .is_none());
        if cancel {
            drop(exchange);
            assert_eq!(credit.page_state(), Some(PageState::RetiredIncomplete));
            drop(held);
            continue;
        }
        drop(held);
        let until = Instant::now() + Duration::from_secs(2);
        let mut flight = loop {
            match exchange
                .step_owned(
                    &mut ledger,
                    &f.publisher,
                    u64::from(f.state.timestamp),
                    &mut entropy,
                )
                .unwrap()
            {
                Turn::Observation(flight) => break flight,
                Turn::Progress(Progress::Waiting) => {
                    assert!(Instant::now() < until);
                    std::thread::sleep(Duration::from_millis(1));
                }
                _ => panic!("capacity wait fabricated completed history"),
            }
        };
        assert_eq!(exchange.messages, 1);
        complete(&mut flight, &mut ledger).unwrap();
        assert_eq!(exchange.resume_observation(&ledger).unwrap(), Some(0));
        assert_eq!(credit.page_state(), Some(PageState::Claimed));
        assert_eq!(exchange.messages, 1);
        assert_eq!(exchange.expires, deadline);
        assert_eq!(
            f.drive(
                &mut exchange,
                &mut ledger,
                Progress::Recovered,
                &mut entropy
            ),
            Ok(true)
        );
        assert_eq!(credit.page_state(), Some(PageState::Committed));
    }
}

#[test]
fn tally_worker_peer_event_holds_eose_and_credit_until_exact_storage_completion() {
    for change_request in [false, true] {
        let f = Fixture::new();
        let root = Root::new();
        let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
        ledger
            .select_proposal_policy(f.policy.configuration)
            .unwrap();
        ledger.test_wallet_context(f.policy.wallet, 2, f.policy.roster.len() as u8);
        let reader = PublisherKey::derive(&secret(2000), &[73; 32], &f.policy.wallet).unwrap();
        let mut writer = Writer::new([90; 32], Authority::adopted()).unwrap();
        let mut entropy = Random(40);
        let mut exchange = writer
            .begin(
                f.config(Mode::PeerInventory { reader: 0 }),
                &ledger,
                f.links(true, Fault::None),
                &mut entropy,
            )
            .unwrap();
        let credit = credit_first(&mut exchange);
        let mut job = loop {
            match exchange
                .step_owned(
                    &mut ledger,
                    &reader,
                    u64::from(f.state.timestamp),
                    &mut entropy,
                )
                .unwrap()
            {
                Turn::Peer(job) => break job,
                Turn::Progress(Progress::Waiting) => {}
                _ => panic!("peer raw job required"),
            }
        };
        assert!(job.poll().is_pending());
        let before = ledger.barriers().count();
        let accounted = (
            exchange.received,
            exchange.messages,
            exchange.requests.len(),
        );
        for _ in 0..20 {
            assert!(exchange.resume_observation(&ledger).unwrap().is_none());
            assert_eq!(credit.page_state(), Some(PageState::Claimed));
            assert!(exchange.routes[0].result.is_none() && !exchange.routes[0].done);
        }
        assert_eq!(ledger.barriers().count(), before);
        let scope = crate::runtime::identity::Scope::new(
            crate::Network::Regtest,
            f.policy.wallet,
            f.policy.roster[0].1,
            ledger.history_identity(),
        )
        .unwrap();
        let execution = crate::store::TallyIntakeExecution::test_new(scope, exchange.expires, 2);
        job.retain(&execution).unwrap();
        job.run(
            &mut ledger,
            execution,
            &crate::store::TallyIntakeExecution::test_admission(),
        );
        assert!(matches!(job.poll(), Poll::Ready(Ok(()))));
        assert!(
            exchange.routes[0].result.is_none(),
            "native completion is not relay evidence"
        );
        if change_request {
            exchange.routes[0].request = None;
            assert!(exchange.resume_observation(&ledger).is_err());
            assert_eq!(credit.page_state(), Some(PageState::RetiredIncomplete));
        } else {
            assert_eq!(exchange.resume_observation(&ledger).unwrap(), Some(0));
            assert_eq!(exchange.routes[0].result.as_ref(), Some(&f.state));
        }
        assert_eq!(
            (
                exchange.received,
                exchange.messages,
                exchange.requests.len()
            ),
            accounted
        );
    }
}

struct PeerTail {
    fixture: Fixture,
    ledger: Ledger,
    reader: PublisherKey,
    exchange: Exchange<Link>,
    entropy: Random,
    _root: Root,
}

/// Stop immediately after the last actual peer write, before its original
/// observation is resumed. Every route still has its authentic queued EOSE.
fn peer_tail() -> PeerTail {
    let fixture = Fixture::new();
    let root = Root::new();
    let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    ledger
        .select_proposal_policy(fixture.policy.configuration)
        .unwrap();
    ledger.test_wallet_context(fixture.policy.wallet, 2, fixture.policy.roster.len() as u8);
    let reader = PublisherKey::derive(&secret(2000), &[73; 32], &fixture.policy.wallet).unwrap();
    let mut writer = Writer::new([90; 32], Authority::adopted()).unwrap();
    let mut entropy = Random(40);
    let mut exchange = writer
        .begin(
            fixture.config(Mode::PeerInventory { reader: 0 }),
            &ledger,
            fixture.links(true, Fault::None),
            &mut entropy,
        )
        .unwrap();
    let mut completed = 0;
    for _ in 0..30 {
        match exchange
            .step_owned(
                &mut ledger,
                &reader,
                u64::from(fixture.state.timestamp),
                &mut entropy,
            )
            .unwrap()
        {
            Turn::Peer(mut job) => {
                let scope = crate::runtime::identity::Scope::new(
                    crate::Network::Regtest,
                    fixture.policy.wallet,
                    fixture.policy.roster[0].1,
                    ledger.history_identity(),
                )
                .unwrap();
                let execution =
                    crate::store::TallyIntakeExecution::test_new(scope, exchange.expires, 2);
                job.retain(&execution).unwrap();
                job.run(
                    &mut ledger,
                    execution,
                    &crate::store::TallyIntakeExecution::test_admission(),
                );
                assert!(matches!(job.poll(), Poll::Ready(Ok(()))));
                completed += 1;
                if completed == exchange.routes.len() {
                    break;
                }
            }
            Turn::Progress(Progress::Waiting) => {}
            _ => panic!("peer must wait for every original write"),
        }
    }
    assert_eq!(completed, exchange.routes.len());
    assert!(exchange.peer_receipt_ready());
    assert!(exchange.routes[..completed - 1]
        .iter()
        .all(|route| route.result.is_some()));
    assert!(exchange.routes.iter().all(|route| !route.done));
    assert!(exchange.routes.iter().all(|route| {
        matches!(route.link.incoming.front(), Some(LinkStep::Message(bytes))
            if matches!(grammar::parse(bytes), Ok(RelayMessage::Eose(_))))
    }));
    PeerTail {
        fixture,
        ledger,
        reader,
        exchange,
        entropy,
        _root: root,
    }
}

#[test]
fn tally_peer_last_receipt_finishes_queued_tail_in_one_bounded_turn() {
    let mut f = peer_tail();
    let expires = f.exchange.expires;
    let requests = f.exchange.requests.clone();
    let messages = f.exchange.messages;
    let queued: Vec<_> = f
        .exchange
        .routes
        .iter()
        .map(|r| r.link.incoming.len())
        .collect();
    let result = f
        .exchange
        .step_owned(
            &mut f.ledger,
            &f.reader,
            u64::from(f.fixture.state.timestamp),
            &mut f.entropy,
        )
        .unwrap();
    assert!(
        matches!(result, Turn::Progress(Progress::Recovered)),
        "the saved last receipt left queued EOSEs behind an unnecessary controller turn"
    );
    assert_eq!(f.exchange.expires, expires, "no new read lifetime");
    assert_eq!(f.exchange.requests, requests, "no new request");
    assert_eq!(
        f.exchange.messages - messages,
        u32::try_from(f.exchange.routes.len()).unwrap()
    );
    for (route, before) in f.exchange.routes.iter().zip(queued) {
        assert_eq!(
            route.link.incoming.len(),
            before - 1,
            "one existing frame per route"
        );
    }
    let proof = f.exchange.finish_peer(&f.ledger).unwrap();
    assert!(proof.current(&f.ledger));
    assert_eq!(proof.test_deadline(), expires);
}

#[test]
fn tally_peer_last_receipt_rechecks_original_authority_before_queued_tail() {
    for fault in 0..5 {
        let mut f = peer_tail();
        let last = f.exchange.routes.len() - 1;
        let queued: Vec<_> = f
            .exchange
            .routes
            .iter()
            .map(|r| r.link.incoming.len())
            .collect();
        let messages = f.exchange.messages;
        match fault {
            0 => f.exchange.expires = crate::elapsed::Deadline::expired(),
            1 => f.exchange.writer.authority.revoke(),
            2 => f.exchange.routes[0].link.authority.revoke(),
            3 => f.exchange.routes[last].request = None,
            _ => f.exchange.routes[last].evidence.as_ref().unwrap().retire(),
        }
        assert!(
            f.exchange
                .step_owned(
                    &mut f.ledger,
                    &f.reader,
                    u64::from(f.fixture.state.timestamp),
                    &mut f.entropy,
                )
                .is_err(),
            "lost original authority {fault}"
        );
        assert_eq!(
            f.exchange.messages, messages,
            "no queued reply consumed after refusal"
        );
        assert_eq!(
            f.exchange
                .routes
                .iter()
                .map(|r| r.link.incoming.len())
                .collect::<Vec<_>>(),
            queued
        );
        assert!(f.exchange.finish_peer(&f.ledger).is_err());
    }
}

#[test]
fn tally_peer_last_receipt_does_not_infer_missing_or_unrelated_completion() {
    for unrelated in [false, true] {
        let mut f = peer_tail();
        let expires = f.exchange.expires;
        let requests = f.exchange.requests.clone();
        let completion = f.exchange.routes[0].link.incoming.pop_front().unwrap();
        if unrelated {
            let id = SubscriptionId::from_random([250; 16]);
            assert!(!requests.contains(&id));
            f.exchange.routes[0].link.push(json!(["EOSE", id.as_str()]));
        }
        let result = f
            .exchange
            .step_owned(
                &mut f.ledger,
                &f.reader,
                u64::from(f.fixture.state.timestamp),
                &mut f.entropy,
            )
            .unwrap();
        assert!(matches!(result, Turn::Progress(Progress::Waiting)));
        assert!(!f.exchange.routes[0].done);
        assert!(f.exchange.routes[1..].iter().all(|r| r.done));
        assert_eq!(f.exchange.expires, expires);
        assert_eq!(f.exchange.requests, requests);
        f.exchange.routes[0].link.incoming.push_front(completion);
        let result = f
            .exchange
            .step_owned(
                &mut f.ledger,
                &f.reader,
                u64::from(f.fixture.state.timestamp),
                &mut f.entropy,
            )
            .unwrap();
        assert!(matches!(result, Turn::Progress(Progress::Recovered)));
        let proof = f.exchange.finish_peer(&f.ledger).unwrap();
        assert!(proof.current(&f.ledger));
        assert_eq!(proof.test_deadline(), expires);
    }
}

#[test]
fn tally_peer_last_receipt_rejects_duplicate_original_before_completion() {
    let mut f = peer_tail();
    let original = f.fixture.original(&f.fixture.state, 60);
    let LinkStep::Message(eose) = f.exchange.routes[0].link.incoming.front().unwrap() else {
        panic!("expected original EOSE");
    };
    let subscription: Value = serde_json::from_slice(eose).unwrap();
    let event: Value = serde_json::from_slice(original.seal()).unwrap();
    let duplicate = serde_json::to_vec(&json!(["EVENT", subscription[1], event])).unwrap();
    f.exchange.routes[0]
        .link
        .incoming
        .push_front(LinkStep::Message(duplicate));
    let messages = f.exchange.messages;
    assert!(f
        .exchange
        .step_owned(
            &mut f.ledger,
            &f.reader,
            u64::from(f.fixture.state.timestamp),
            &mut f.entropy,
        )
        .is_err());
    assert_eq!(f.exchange.messages, messages + 1);
    assert!(f.exchange.routes.iter().all(|r| !r.done));
    assert!(f.exchange.finish_peer(&f.ledger).is_err());
}
