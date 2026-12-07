//! Both receipt profiles drive the real exchange, original cryptography and
//! physical native journal. CorrelatedResponse is a modeled adapter, not a web
//! implementation. Actual shared/direct sockets are covered by the companion.
use super::*;
use evidence::EvidenceClass::{self, CorrelatedResponse, LocalFlushed};
const CLASSES: [EvidenceClass; 2] = [LocalFlushed, CorrelatedResponse];

fn links(f: &Fixture, class: EvidenceClass, fault: Fault) -> Vec<Link> {
    f.links(true, fault)
        .into_iter()
        .map(|mut link| {
            link.class = class;
            link
        })
        .collect()
}

#[test]
fn tally_evidence_t01_pre_admission_reply_cannot_recover() {
    for class in CLASSES {
        let f = Fixture::new();
        let root = Root::new();
        let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
        let mut writer = Writer::new([90; 32], Authority::adopted()).unwrap();
        let mut entropy = Random(40);
        let mut e = writer
            .begin(
                f.config(Mode::ExistingResources),
                &ledger,
                links(&f, class, Fault::NotAdmitted),
                &mut entropy,
            )
            .unwrap();
        assert_eq!(
            f.drive(&mut e, &mut ledger, Progress::Recovered, &mut entropy),
            Err(Error::Incomplete)
        );
        assert!(e.recovered_signing(&ledger).is_err());
    }
}

#[test]
fn tally_evidence_t02_native_early_response_waits_for_flush() {
    tally_exchange_waits_for_real_flush_when_replies_arrive_early();
}

#[test]
fn tally_evidence_t02_native_auth_ack_waits_for_its_own_flush() {
    let f = Fixture::new();
    let root = Root::new();
    let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    let mut writer = Writer::new([90; 32], Authority::adopted()).unwrap();
    let mut entropy = Random(40);
    let mut e = writer
        .begin(
            f.config(Mode::ExistingResources),
            &ledger,
            links(&f, LocalFlushed, Fault::Auth),
            &mut entropy,
        )
        .unwrap();
    for _ in 0..8 {
        if e.routes[1].auth.as_ref().is_some_and(|a| a.proof.is_some()) {
            break;
        }
        e.step(
            &mut ledger,
            &f.publisher,
            u64::from(f.state.timestamp),
            &mut entropy,
        )
        .unwrap();
    }
    let auth = e.routes[1].auth.as_ref().unwrap();
    assert!(auth
        .evidence
        .as_ref()
        .is_some_and(|proof| !proof.locally_flushed()));
    let incoming = &mut e.routes[1].link.incoming;
    let at=incoming.iter().position(|item| matches!(item, LinkStep::Message(bytes) if matches!(grammar::parse(bytes),Ok(RelayMessage::Ok{..})))).unwrap();
    let ack = incoming.remove(at).unwrap();
    incoming.push_front(ack);
    e.step(
        &mut ledger,
        &f.publisher,
        u64::from(f.state.timestamp),
        &mut entropy,
    )
    .unwrap();
    assert_eq!(e.routes[1].early.len(), 1);
    assert!(e.routes[1].awaiting_auth);
    assert_eq!(
        f.drive(&mut e, &mut ledger, Progress::Recovered, &mut entropy),
        Ok(true)
    );
}

#[test]
fn tally_evidence_t03_native_missing_flush_never_downgrades() {
    let f = Fixture::new();
    let root = Root::new();
    let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    let mut writer = Writer::new([90; 32], Authority::adopted()).unwrap();
    let mut entropy = Random(40);
    let mut e = writer
        .begin(
            f.config(Mode::ExistingResources),
            &ledger,
            links(&f, LocalFlushed, Fault::BeforeFlush),
            &mut entropy,
        )
        .unwrap();
    // Even a driver claiming a new capability later cannot change the capture.
    e.routes[1].link.class = CorrelatedResponse;
    assert_eq!(
        f.drive(&mut e, &mut ledger, Progress::Recovered, &mut entropy),
        Err(Error::Incomplete)
    );
}

#[test]
fn tally_evidence_t04_correlated_response_confirms_without_fabricated_flush() {
    for fault in [Fault::None, Fault::Auth, Fault::RetireOnce] {
        let f = Fixture::new();
        let root = Root::new();
        let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
        let mut writer = Writer::new([90; 32], Authority::adopted()).unwrap();
        let mut entropy = Random(40);
        let mut e = writer
            .begin(
                f.config(Mode::ExistingResources),
                &ledger,
                links(&f, CorrelatedResponse, fault),
                &mut entropy,
            )
            .unwrap();
        assert_eq!(
            f.drive(&mut e, &mut ledger, Progress::Recovered, &mut entropy),
            Ok(true)
        );
        e.publish(&mut ledger, f.next(&e, true)).unwrap();
        assert_eq!(
            f.drive(&mut e, &mut ledger, Progress::Confirmed, &mut entropy),
            Ok(true)
        );
        assert!(e
            .routes
            .iter()
            .all(|r| !r.evidence.as_ref().unwrap().locally_flushed()));
        assert!(e
            .finish(&mut ledger)
            .unwrap()
            .with_private_entry(|| ())
            .is_some());
    }
}

#[test]
fn tally_evidence_t05_queue_or_drain_without_replies_is_not_history() {
    for class in CLASSES {
        for fault in [Fault::None, Fault::NotAdmitted] {
            let f = Fixture::new();
            let root = Root::new();
            let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
            let mut writer = Writer::new([90; 32], Authority::adopted()).unwrap();
            let mut entropy = Random(40);
            let mut e = writer
                .begin(
                    f.config(Mode::ExistingResources),
                    &ledger,
                    links(&f, class, fault),
                    &mut entropy,
                )
                .unwrap();
            for route in &mut e.routes {
                route
                    .link
                    .incoming
                    .retain(|m| matches!(m, LinkStep::Written(..)));
            }
            assert_eq!(
                f.drive(&mut e, &mut ledger, Progress::Recovered, &mut entropy),
                Ok(false)
            );
            assert!(e.recovered_signing(&ledger).is_err());
            assert!(ledger
                .tally_checkpoint_slot(f.scope())
                .unwrap()
                .confirmed
                .is_none());
        }
    }
}

#[test]
fn tally_evidence_t06_replaced_connection_or_owner_rejects_queued_replies() {
    for class in CLASSES {
        for cause in 0..3 {
            let f = Fixture::new();
            let root = Root::new();
            let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
            let owner = Authority::adopted();
            let mut writer = Writer::new([90; 32], owner.clone()).unwrap();
            let mut entropy = Random(40);
            let mut e = writer
                .begin(
                    f.config(Mode::ExistingResources),
                    &ledger,
                    links(&f, class, Fault::None),
                    &mut entropy,
                )
                .unwrap();
            match cause {
                0 => owner.revoke(),
                1 => e.routes[1].link.authority.revoke(),
                _ => e.routes[1].connection.revoke(),
            }
            assert_eq!(
                f.drive(&mut e, &mut ledger, Progress::Recovered, &mut entropy),
                Err(Error::Closed)
            );
            assert!(ledger
                .tally_checkpoint_slot(f.scope())
                .unwrap()
                .observed
                .is_none());
        }
    }
}

#[test]
fn tally_evidence_t07_reissue_cannot_inherit_old_id_or_partial_head() {
    for class in CLASSES {
        let f = Fixture::new();
        let root = Root::new();
        let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
        let mut writer = Writer::new([90; 32], Authority::adopted()).unwrap();
        let mut entropy = Random(40);
        let mut e = writer
            .begin(
                f.config(Mode::ExistingResources),
                &ledger,
                links(&f, class, Fault::RetireOnce),
                &mut entropy,
            )
            .unwrap();
        let old = e.routes[1].request.unwrap();
        let expires = e.expires;
        while e.routes[1].link.requests == 1 {
            e.step(
                &mut ledger,
                &f.publisher,
                u64::from(f.state.timestamp),
                &mut entropy,
            )
            .unwrap();
        }
        assert_ne!(e.routes[1].request, Some(old));
        assert!(e.routes[1].result.is_none());
        assert!(!e.routes[1].done);
        e.routes[1]
            .link
            .incoming
            .retain(|step| matches!(step, LinkStep::Written(..)));
        let event: Value = serde_json::from_slice(f.original(&f.state, 10).event()).unwrap();
        e.routes[1].link.push(json!(["EVENT", old.as_str(), event]));
        e.routes[1].link.push(json!(["EOSE", old.as_str()]));
        assert_eq!(
            f.drive(&mut e, &mut ledger, Progress::Recovered, &mut entropy),
            Ok(false)
        );
        assert_eq!(e.expires, expires);
        assert!(e.routes[1].result.is_none());
    }
}

#[test]
fn tally_evidence_t08_gap_auth_duplicate_truncation_and_forgery_refuse() {
    for class in CLASSES {
        for case in 0..6 {
            let f = Fixture::new();
            let root = Root::new();
            let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
            let mut writer = Writer::new([90; 32], Authority::adopted()).unwrap();
            let mut entropy = Random(40);
            let fault = match case {
                0 => Fault::Duplicate,
                1 => Fault::NoEose,
                2 => Fault::AuthHidden,
                3 => Fault::AuthRefused,
                _ => Fault::None,
            };
            let mut e = writer
                .begin(
                    f.config(Mode::ExistingResources),
                    &ledger,
                    links(&f, class, fault),
                    &mut entropy,
                )
                .unwrap();
            if case == 4 {
                e.routes[1].link.incoming.push_front(LinkStep::Lagged);
            }
            if case == 5 {
                for item in &mut e.routes[1].link.incoming {
                    if let LinkStep::Message(bytes) = item {
                        let mut value: Value = serde_json::from_slice(bytes).unwrap();
                        if value[0] == "EVENT" {
                            value[2]["sig"] = json!("00".repeat(64));
                            *bytes = serde_json::to_vec(&value).unwrap();
                        }
                    }
                }
            }
            assert_ne!(
                f.drive(&mut e, &mut ledger, Progress::Recovered, &mut entropy),
                Ok(true)
            );
            assert!(e.recovered_signing(&ledger).is_err());
        }
    }
}

#[test]
fn tally_evidence_t09_ack_requires_send_and_exact_readback_on_every_route() {
    for class in CLASSES {
        for fault in [
            Fault::NoAck,
            Fault::NoReadback,
            Fault::OldReadback,
            Fault::HoldWrite,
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
                    links(&f, class, fault),
                    &mut entropy,
                )
                .unwrap();
            assert_eq!(
                f.drive(&mut e, &mut ledger, Progress::Recovered, &mut entropy),
                Ok(true)
            );
            e.publish(&mut ledger, f.next(&e, true)).unwrap();
            if matches!(fault, Fault::HoldWrite) {
                let id = event::lower_hex(&e.intended.as_ref().unwrap().id());
                e.routes[1].link.push(json!(["OK", id, true, ""]));
            }
            assert_ne!(
                f.drive(&mut e, &mut ledger, Progress::Confirmed, &mut entropy),
                Ok(true)
            );
            assert!(ledger
                .tally_checkpoint_slot(f.scope())
                .unwrap()
                .confirmed
                .is_none());
            assert!(e.finish(&mut ledger).is_err());
        }
    }
}

#[test]
fn tally_evidence_t10_all_configured_routes_are_required() {
    for class in CLASSES {
        let f = Fixture::new();
        let root = Root::new();
        let ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
        let mut writer = Writer::new([90; 32], Authority::adopted()).unwrap();
        let mut entropy = Random(40);
        let mut routes = links(&f, class, Fault::None);
        routes.pop();
        assert!(writer
            .begin(
                f.config(Mode::ExistingResources),
                &ledger,
                routes,
                &mut entropy
            )
            .is_err());
    }
}

#[test]
fn tally_evidence_t11_late_original_after_transfer_cannot_lower_durable_floor() {
    for class in CLASSES {
        let f = Fixture::new();
        let root = Root::new();
        let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
        let original = f.original(&f.state, 10);
        ledger.prepare_tally_checkpoint(&original).unwrap();
        ledger
            .record_tally_confirmation(f.scope(), original.id())
            .unwrap();
        let owner = Authority::adopted();
        let mut writer = Writer::new([90; 32], owner.clone()).unwrap();
        let mut entropy = Random(40);
        let mut e = writer
            .begin(
                f.config(Mode::ExistingResources),
                &ledger,
                links(&f, class, Fault::NoAck),
                &mut entropy,
            )
            .unwrap();
        assert_eq!(
            f.drive(&mut e, &mut ledger, Progress::Recovered, &mut entropy),
            Ok(true)
        );
        let mut burned = successor(&f.state, 1);
        burned.runtime = e.runtime();
        burned.attempt = e.attempt();
        let delayed = f.original(&burned, 20);
        let exact = delayed.event().to_vec();
        e.publish(&mut ledger, delayed).unwrap();
        owner.revoke();
        assert!(e
            .step(
                &mut ledger,
                &f.publisher,
                u64::from(f.state.timestamp),
                &mut entropy
            )
            .is_err());
        drop(e);
        drop(writer);
        drop(ledger);
        let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
        let mut next = Writer::new([91; 32], Authority::adopted()).unwrap();
        let mut restored = next
            .begin(
                f.config(Mode::ExistingResources),
                &ledger,
                links(&f, class, Fault::None),
                &mut entropy,
            )
            .unwrap();
        assert_eq!(
            f.drive(
                &mut restored,
                &mut ledger,
                Progress::Recovered,
                &mut entropy
            ),
            Ok(true)
        );
        assert_eq!(
            restored.recovered_signing(&ledger).unwrap().2.windows[0].unavailable,
            1
        );
        assert_ne!(restored.attempt(), burned.attempt);
        // Previously admitted bytes arrive unchanged after the new owner starts.
        let late = tally::open_original(
            &exact,
            &f.stream,
            &f.policy,
            1,
            f.publisher.public(),
            f.config(Mode::ExistingResources).window,
        )
        .unwrap();
        ledger.observe_tally_checkpoint(&late).unwrap();
        ledger.observe_tally_checkpoint(&original).unwrap();
        let slot = ledger.tally_checkpoint_slot(f.scope()).unwrap();
        let floor = slot.latest().unwrap().unwrap().checkpoint().unwrap();
        assert_eq!(floor, burned);
        assert_eq!(
            ledger
                .tally_checkpoint_event(slot.prepared.as_ref().unwrap())
                .unwrap(),
            exact
        );
        assert!(restored.finish(&mut ledger).is_err());
    }
}

#[test]
fn tally_evidence_t12_expiration_rejects_read_and_private_entry() {
    for class in CLASSES {
        let f = Fixture::new();
        let root = Root::new();
        let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
        let mut writer = Writer::new([90; 32], Authority::adopted()).unwrap();
        let mut entropy = Random(40);
        let mut e = writer
            .begin(
                f.config(Mode::ExistingResources),
                &ledger,
                links(&f, class, Fault::None),
                &mut entropy,
            )
            .unwrap();
        assert_eq!(
            f.drive(&mut e, &mut ledger, Progress::Recovered, &mut entropy),
            Ok(true)
        );
        e.publish(&mut ledger, f.next(&e, true)).unwrap();
        assert_eq!(
            f.drive(&mut e, &mut ledger, Progress::Confirmed, &mut entropy),
            Ok(true)
        );
        let mut confirmation = e.finish(&mut ledger).unwrap();
        confirmation.exchange.expires = crate::elapsed::Deadline::expired();
        assert!(confirmation.check(&ledger).is_err());
        assert!(confirmation
            .with_private_entry(|| panic!("expired private entry"))
            .is_none());
    }
    tally_exchange_preemption_cannot_renew_deadline_or_exhaust_unbounded_requests();
}
