use super::*;
use bitcoin::hex::FromHex;

fn records() -> BTreeMap<String, Wire> {
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../roundtable-core/tests/fixtures/negotiation/message_vectors.json"
    ))
    .unwrap();
    fixture["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .chain(fixture["valid_variants"].as_array().unwrap())
        .map(|r| {
            (
                r["name"].as_str().unwrap().to_owned(),
                Wire::decode(&Vec::<u8>::from_hex(r["cbor_hex"].as_str().unwrap()).unwrap())
                    .unwrap(),
            )
        })
        .collect()
}

struct Home(std::path::PathBuf);
impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn fixture() -> (Home, crate::table::seams::StoreLayout, Ledger, Session) {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let serial = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "roundtable-originals-{}-{stamp}-{serial}",
        std::process::id()
    ));
    std::fs::create_dir(&path).unwrap();
    let home = Home(path);
    let layout = crate::table::seams::StoreLayout::beside(&home.0, "table");
    let mut ledger = Ledger::open(&layout, &mut crate::table::member::OsEntropy).unwrap();
    let mut invitation = [0; 32];
    invitation[31] = 3;
    let session = Session::start(
        &mut ledger,
        records()["intent"].clone(),
        1,
        [0xb2; 32],
        Some(SecretKey::from_slice(&invitation).unwrap()),
        vec![],
        None,
        100,
    )
    .unwrap();
    (home, layout, ledger, session)
}

#[test]
fn selection_reuses_only_the_same_signed_inputs_and_checks_hold_each_time() {
    let (_home, _layout, _ledger, mut session) = fixture();
    let first = session.project_originals().unwrap();
    assert!(first.selection.get().is_none());
    assert!(matches!(session.selection(), Ok(Selection::Pending { .. })));
    assert!(first.selection.get().is_some());
    session.state.hold = true;
    assert!(matches!(session.selection(), Err(Error::Decision)));
    session.state.hold = false;
    session.state.intent[0] = 0xff;
    assert!(session.selection().is_err());
    assert!(!Arc::ptr_eq(&first, &session.project_originals().unwrap()));
}

#[test]
fn originals_projection_reuses_only_public_bytes_while_deadlines_stay_live() {
    let (_home, _layout, mut ledger, mut session) = fixture();
    assert!(session.original_projection.borrow().is_none());
    let first = session.project_originals().unwrap();
    assert_eq!(session.outcome().unwrap(), Outcome::Pending);
    assert_eq!(session.originals().unwrap(), first.wires);
    assert!(Arc::ptr_eq(&first, &session.project_originals().unwrap()));
    assert!(session.service_active(101));
    let deadline = session.service_deadline();
    session.observe_time(&mut ledger, deadline).unwrap();
    assert!(Arc::ptr_eq(&first, &session.project_originals().unwrap()));
    assert!(!session.service_active(deadline));
    assert!(
        !session.service_active(101),
        "cached public bytes must not revive a lease"
    );
    assert!(!session.decided());
    assert!(!session.approved());
}

#[test]
fn originals_projection_changes_with_exact_bytes_and_never_hides_decode_failure() {
    let (_home, _layout, _ledger, mut session) = fixture();
    let wires = records();
    // Controlled read-only states compare the optimized projection to the
    // uncached reducer. They do not bypass intake in a live signing owner.
    for names in [
        vec!["intent"],
        vec!["intent", "agreement_archive"],
        vec!["intent", "agreement_archive", "invitation_rejection"],
        vec!["intent", "invitation_rejection"],
    ] {
        session.state.originals = names
            .iter()
            .map(|name| Retained {
                raw: wires[*name].encode(),
                next: 100,
                attempts: 0,
            })
            .collect();
        assert_eq!(session.outcome(), session.state.outcome());
        assert_eq!(session.originals().unwrap(), session.state.wires().unwrap());
        assert_eq!(
            session.project_originals().unwrap().digest,
            session.originals_digest()
        );
    }
    assert_eq!(session.outcome().unwrap(), Outcome::Rejected);
    let old = session.project_originals().unwrap();
    session.state.originals.reverse();
    assert!(!Arc::ptr_eq(&old, &session.project_originals().unwrap()));
    assert_eq!(session.originals().unwrap(), session.state.wires().unwrap());
    // Canonical, same-size bytes with a changed signature still need parsing.
    // Authentication remains the intake boundary's separate responsibility.
    let old = session.project_originals().unwrap();
    *session.state.originals[0].raw.last_mut().unwrap() ^= 1;
    assert!(!Arc::ptr_eq(&old, &session.project_originals().unwrap()));
    assert_ne!(session.originals().unwrap(), old.wires);
    let valid = session.state.originals[0].raw.clone();
    session.state.originals[0].raw[0] = 0xff;
    assert!(session.originals().is_err());
    assert_eq!(session.outcome(), session.state.outcome());
    assert!(session.outcome().is_err());
    session.state.originals[0].raw = valid;
    assert_eq!(session.originals().unwrap(), session.state.wires().unwrap());
    let mut detached = session.originals().unwrap();
    detached.clear();
    assert!(!session.originals().unwrap().is_empty());
}

#[test]
fn originals_projection_reopens_cold_and_preserves_durable_refusal() {
    let (_home, layout, mut ledger, mut session) = fixture();
    let pending = session.project_originals().unwrap();
    session
        .reject(&mut ledger, None, RejectReason::NoCommonOffer, 101)
        .unwrap();
    assert_eq!(session.outcome().unwrap(), Outcome::Rejected);
    assert!(!Arc::ptr_eq(
        &pending,
        &session.project_originals().unwrap()
    ));
    let originals = session.originals().unwrap();
    drop(session);
    drop(ledger);
    let mut ledger = Ledger::open(&layout, &mut crate::table::member::OsEntropy).unwrap();
    let mut session = Session::reopen(&mut ledger).unwrap().unwrap();
    assert!(session.original_projection.borrow().is_none());
    assert_eq!(session.outcome().unwrap(), Outcome::Rejected);
    assert_eq!(session.originals().unwrap(), originals);
    assert!(session.decided());
    assert!(!session.approved());
    assert!(session
        .approve(&mut ledger, &SecretKey::from_slice(&[4; 32]).unwrap(), 102)
        .is_err());
}

#[test]
fn originals_projection_wake_keeps_live_retry_receipt_quota_and_owner_state() {
    let (_home, _layout, _ledger, mut session) = fixture();
    let wires = records();
    assert!(!wires["intent"].archive_only());
    assert!(wires["agreement_archive"].archive_only());
    session.state.originals = vec![
        Retained {
            raw: wires["intent"].encode(),
            next: 150,
            attempts: 0,
        },
        Retained {
            raw: wires["agreement_archive"].encode(),
            next: 110,
            attempts: 0,
        },
    ];
    session.state.receipt_next = 170;
    let original = session.project_originals().unwrap();
    assert_eq!(session.next_wake_for(101, None), Some(150));
    // The decoded bytes stay identical while live retry/receipt facts change.
    session.state.originals[0].next = 190;
    assert_eq!(session.next_wake_for(101, None), Some(170));
    session.state.receipt_next = 210;
    session.state.quota_retry = Some(205);
    assert_eq!(session.next_wake_for(101, None), Some(205));
    assert_eq!(session.next_wake_for(208, None), Some(208));
    assert!(Arc::ptr_eq(
        &original,
        &session.project_originals().unwrap()
    ));

    session.state.clock = session.service_deadline();
    assert_eq!(session.next_wake_for(101, None), None);
    // An explicitly live foreground owner follows the existing delivery rule;
    // a restored, retired or transferring owner cannot use that exception.
    let foreground = crate::socket::hub::Authority::adopted();
    assert_eq!(session.next_wake_for(101, Some(&foreground)), Some(205));
    session.state.restored = true;
    assert_eq!(session.next_wake_for(101, Some(&foreground)), None);
    session.state.restored = false;
    session.state.retired = true;
    assert_eq!(session.next_wake_for(101, Some(&foreground)), None);
    session.state.retired = false;
    session.transfer_pending = true;
    assert_eq!(session.next_wake_for(101, Some(&foreground)), None);
}

#[test]
fn originals_projection_wake_observes_changed_bytes_and_skips_only_malformed_records() {
    let (_home, _layout, _ledger, mut session) = fixture();
    let wires = records();
    session.state.originals = vec![
        Retained {
            raw: wires["intent"].encode(),
            next: 150,
            attempts: 0,
        },
        Retained {
            raw: wires["agreement_archive"].encode(),
            next: 110,
            attempts: 0,
        },
    ];
    session.state.receipt_next = 200;
    let _held = session.project_originals().unwrap();
    assert_eq!(session.next_wake_for(101, None), Some(150));
    session.state.originals.reverse();
    assert_eq!(session.next_wake_for(101, None), Some(150));
    session.state.originals.reverse();
    // Same record position, different current wire classification.
    session.state.originals[1].raw = wires["intent"].encode();
    assert_eq!(session.next_wake_for(101, None), Some(110));
    let _changed = session.project_originals().unwrap();
    session.state.originals[1].raw[0] = 0xff;
    // Keep the original per-record scheduling behavior on malformed storage;
    // an old decoded entry must not suppress or resurrect another record.
    assert_eq!(session.next_wake_for(101, None), Some(150));
    session.state.originals[0].raw[0] = 0xff;
    assert_eq!(session.next_wake_for(101, None), Some(200));
    session.state.receipt_next = 120;
    assert_eq!(session.next_wake_for(101, None), Some(120));
    session.state.originals[0].raw = wires["intent"].encode();
    session.state.originals[1].raw = wires["agreement_archive"].encode();
    session.state.receipt_next = 200;
    assert_eq!(session.next_wake_for(101, None), Some(150));
}

#[test]
fn originals_projection_agreement_receipts_follow_current_scope_and_seats() {
    let wires = records();
    let archives = vec![(wires["intent"].clone(), wires["agreement_archive"].clone())];
    let archives = {
        let mut archives = archives;
        let raw = Vec::<u8>::from_hex(
            include_str!("../../../../roundtable-core/tests/fixtures/negotiation/frost-2of2.hex")
                .trim(),
        )
        .unwrap();
        let agreement = Wire::decode(&raw).unwrap();
        let Wire::FrostAgreement { intent, .. } = &agreement else {
            panic!("FROST fixture")
        };
        archives.push(((**intent).clone(), agreement));
        archives
    };
    for (intent, agreement) in archives {
        let (_home, _layout, _ledger, mut session) = fixture();
        // Read-model fault controls only: intake authentication is unchanged.
        session.state.intent = intent.encode();
        session.state.originals = [intent, agreement.clone()]
            .iter()
            .map(|wire| Retained {
                raw: wire.encode(),
                next: 100,
                attempts: 0,
            })
            .collect();
        let Outcome::Formed(exact) = session.outcome().unwrap() else {
            panic!("formed fixture")
        };
        let kind = agreement.kind();
        let other_kind = if kind == 7 { 9 } else { 7 };
        let original = session.project_originals().unwrap();
        let members = session.intent().unwrap().intent().unwrap().members;
        assert!(members >= 2);
        let mut other_exact = exact;
        other_exact[0] ^= 1;
        session
            .state
            .receipts
            .insert(0, [(other_kind, exact), (kind, other_exact)].into());
        session
            .state
            .receipts
            .insert(members, [(kind, exact)].into());
        assert_eq!(session.agreement_receipts().unwrap(), (0, false));
        session.state.receipts.insert(0, [(kind, exact)].into());
        assert_eq!(session.agreement_receipts().unwrap(), (1, false));
        session
            .state
            .receipts
            .insert(session.seat(), [(kind, exact)].into());
        assert_eq!(session.agreement_receipts().unwrap(), (2, true));
        // Expiry removes execution eligibility, not authenticated receipt facts.
        session.state.clock = session.service_deadline();
        assert!(!session.service_active(101));
        assert_eq!(session.agreement_receipts().unwrap(), (2, true));
        session.state.receipts.remove(&session.seat());
        assert_eq!(session.agreement_receipts().unwrap(), (1, false));
        assert!(Arc::ptr_eq(
            &original,
            &session.project_originals().unwrap()
        ));
        // The same receipts cannot declare an absent or unreadable agreement.
        let raw = session.state.originals.pop().unwrap();
        assert_eq!(session.outcome().unwrap(), Outcome::Pending);
        assert_eq!(session.agreement_receipts().unwrap(), (0, false));
        session.state.originals.push(raw);
        session.state.originals[1].raw[0] = 0xff;
        assert!(session.outcome().is_err());
        assert!(session.agreement_receipts().is_err());
    }
}

#[test]
fn originals_projection_matches_record_boundaries_count_and_current_digest() {
    let (_home, _layout, _ledger, mut session) = fixture();
    let wires = records();
    // Faults in the read model, not authenticated intake or a signing owner.
    let originals = ["intent", "agreement_archive"]
        .iter()
        .map(|name| Retained {
            raw: wires[*name].encode(),
            next: 100,
            attempts: 0,
        })
        .collect::<Vec<_>>();
    session.state.originals = originals.clone();
    let original = session.project_originals().unwrap();
    assert_eq!(original.digest, session.originals_digest());
    assert!(Arc::ptr_eq(
        &original,
        &session.project_originals().unwrap()
    ));

    // Identical concatenated bytes do not make different record boundaries
    // interchangeable: both the parser and externally used digest must change.
    let byte = session.state.originals[1].raw.remove(0);
    session.state.originals[0].raw.push(byte);
    assert_eq!(
        session
            .state
            .originals
            .iter()
            .flat_map(|r| r.raw.iter())
            .collect::<Vec<_>>(),
        originals
            .iter()
            .flat_map(|r| r.raw.iter())
            .collect::<Vec<_>>()
    );
    assert_ne!(original.digest, session.originals_digest());
    assert!(session.originals().is_err());
    assert!(session.original_projection.borrow().is_none());

    session.state.originals = originals.clone();
    let restored = session.project_originals().unwrap();
    assert_eq!(restored.digest, original.digest);
    assert_eq!(restored.wires, original.wires);
    session.state.originals.push(Retained {
        raw: vec![],
        next: 100,
        attempts: 0,
    });
    assert_ne!(restored.digest, session.originals_digest());
    assert!(session.originals().is_err());
    assert!(session.original_projection.borrow().is_none());
    session.state.originals = originals;
    session.state.originals.pop();
    let removed = session.project_originals().unwrap();
    assert_eq!(removed.digest, session.originals_digest());
    assert_ne!(removed.digest, original.digest);
    assert_eq!(removed.outcome, session.state.outcome());
    assert_eq!(removed.wires, session.state.wires().unwrap());
}

#[test]
fn originals_projection_bounds_copied_public_bytes_before_parsing() {
    let (_home, _layout, _ledger, mut session) = fixture();
    let raw = records()["intent"].encode();
    // Repeated valid encodings exercise the read-model allocation ceiling;
    // this is not an intake-valid table and never authorizes private work.
    let count = RAW_LIMIT / raw.len();
    assert!(count > 1);
    session.state.originals = (0..count)
        .map(|_| Retained {
            raw: raw.clone(),
            next: 100,
            attempts: 0,
        })
        .collect();
    let held = session.project_originals().unwrap();
    assert_eq!(
        held.raw.iter().map(|r| r.len()).sum::<usize>(),
        count * raw.len()
    );
    assert!(count * raw.len() <= RAW_LIMIT);
    assert_eq!(held.digest, session.originals_digest());
    assert!(Arc::ptr_eq(&held, &session.project_originals().unwrap()));
    drop(held);
    session.state.originals.push(Retained {
        raw,
        next: 100,
        attempts: 0,
    });
    assert!(matches!(session.project_originals(), Err(Error::Bounds)));
    assert!(session.original_projection.borrow().is_none());
    session.state.originals.clear();
    let empty = session.project_originals().unwrap();
    assert!(empty.raw.is_empty());
    assert_eq!(empty.digest, session.originals_digest());
    assert_eq!(empty.outcome, session.state.outcome());
}

#[test]
fn schedule_commits_reopen_exactly_without_updating_formation_evidence() {
    let (_home, layout, mut ledger, mut session) = fixture();
    // Abort any rewrite of the signed evidence during delivery-only changes.
    ledger.connection().execute_batch("CREATE TEMP TRIGGER no_evidence_rewrite BEFORE UPDATE ON negotiation_evidence BEGIN SELECT RAISE(ABORT,'unchanged evidence'); END;").unwrap();
    let mut next = session.state.clone();
    next.tick(140);
    next.originals[0].attempts = 4;
    next.originals[0].next = 240;
    next.receipt_next = 220;
    next.publications.push((140, 150));
    next.quota_retry = Some(200);
    let expected = serde_json::to_vec(&next).unwrap();
    session
        .commit_delivery(&mut ledger, next, None, &[])
        .unwrap();
    assert_eq!(ledger.negotiation_snapshot().unwrap().unwrap().3, expected);
    drop(ledger);
    let mut reopened = Ledger::open(&layout, &mut crate::table::member::OsEntropy).unwrap();
    let restored = Session::reopen(&mut reopened).unwrap().unwrap();
    assert_eq!(serde_json::to_vec(&restored.state).unwrap(), expected);
}

#[test]
fn all_exact_receipts_stop_original_retries_and_explicit_retry_replays_once() {
    let (_home, _layout, mut ledger, mut session) = fixture();
    let wire = session.intent().unwrap();
    let subject = wire.subject().unwrap();
    let n = wire.intent().unwrap().members;
    session.state.originals[0].attempts = 1;
    session.state.receipt_next = 500;
    for seat in (0..n)
        .filter(|seat| *seat != session.seat())
        .collect::<Vec<_>>()
    {
        session
            .state
            .receipts
            .insert(seat, vec![(subject.kind, [99; 32])]);
    }
    assert_eq!(session.next_wake_for(110, None), Some(110));
    for known in session.state.receipts.values_mut() {
        *known = vec![(subject.kind, subject.id)];
    }
    assert_eq!(session.next_wake_for(110, None), Some(500));
    assert!(session
        .next_publication(&mut ledger, None, 110, |_| Ok(100))
        .unwrap()
        .is_none());
    assert_eq!(
        session
            .next_publication(&mut ledger, None, 500, |_| Ok(100))
            .unwrap()
            .unwrap()
            .kind(),
        6
    );
    session.retry_delivery(&mut ledger, 510).unwrap();
    assert_eq!(
        session
            .next_publication(&mut ledger, None, 510, |_| Ok(100))
            .unwrap()
            .unwrap()
            .subject(),
        Some(subject)
    );
    assert_eq!(
        session
            .next_publication(&mut ledger, None, 510, |_| Ok(100))
            .unwrap()
            .unwrap()
            .kind(),
        6
    );
    assert!(session
        .next_publication(&mut ledger, None, 540, |_| Ok(100))
        .unwrap()
        .is_none());
}

#[test]
fn missing_formation_evidence_cannot_be_loaded_as_a_complete_snapshot() {
    let (_home, _layout, mut ledger, session) = fixture();
    let full = serde_json::to_vec(&session.state).unwrap();
    drop(session);
    let tx = ledger.connection().unchecked_transaction().unwrap();
    tx.execute("DELETE FROM negotiation_evidence", []).unwrap();
    tx.execute("UPDATE negotiation_state SET snapshot=?1", [full])
        .unwrap();
    tx.commit().unwrap();
    assert!(matches!(Session::reopen(&mut ledger), Err(Error::Storage)));
}
