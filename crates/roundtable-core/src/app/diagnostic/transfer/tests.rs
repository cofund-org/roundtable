use super::*;
use serde_json::{json, Value};
fn label() -> Label {
    Label::new("ab".repeat(32)).unwrap()
}
fn entry() -> Entry {
    Entry {
        sequence: u64::MAX,
        timestamp_unix_ms: u64::MAX - 1,
        channel: Channel::Nostr,
        table_context: Some("table".into()),
        endpoint: Some("wss://relay.example".into()),
        direction: "inbound".into(),
        operation: "publication".into(),
        status: "refused".into(),
        summary: "Observation".into(),
        schema_version: u32::MAX,
        timestamp: "outlying-time".into(),
        run_id: "run".into(),
        category: Category::NostrDelivery,
        level: Level::Warn,
        event: "publication.ack_applied".into(),
        outcome: Some("refused".into()),
        evidence: Some("courier_state_applied".into()),
        operation_id: Some("op".into()),
        parent_operation_id: Some("parent".into()),
        root_operation_id: Some("root".into()),
        trigger: Some("user".into()),
        scheme: Some("frost".into()),
        txid: Some("01".repeat(32)),
        signing_session_id: Some("02".repeat(32)),
        formation_candidate_id: Some("03".repeat(32)),
        nostr_event_id: Some("04".repeat(32)),
        subscription_id: Some("subscription".into()),
        connection_id: Some("connection".into()),
        revision: Some(u64::MAX),
        fields_json: json!({"message":"雪🙂".repeat(800)}).to_string(),
        truncated_fields: vec!["fields.previous".into()],
    }
}
fn page() -> Page {
    Page {
        entries: vec![entry()],
        oldest_retained_sequence: Some(u64::MAX - 2),
        latest_sequence: u64::MAX,
        next_before: Some(u64::MAX - 1),
        dropped_records: u64::MAX,
        persistence_healthy: false,
        total_matching: u64::MAX,
        oldest_timestamp_unix_ms: Some(u64::MAX - 3),
        latest_timestamp_unix_ms: None,
        tables: (0..300).map(|i| format!("table-{i:04}")).collect(),
        categories: vec![Category::NostrDelivery, Category::BitcoinWallet],
        endpoints: (0..270)
            .map(|i| format!("wss://relay-{i}.example"))
            .collect(),
        queue_drops: u64::MAX,
        suppressed_records: u64::MAX - 1,
        write_failures: u64::MAX - 2,
        invalid_records: u64::MAX - 3,
        capture: Capture {
            level: Level::Trace,
            table_context: None,
            categories: vec![Category::NostrDelivery],
            expires_unix_ms: Some(u64::MAX),
        },
    }
}
fn frames(page: Page) -> Vec<Vec<u8>> {
    let mut sender = Sender::new(label(), page).unwrap();
    let mut result = Vec::new();
    loop {
        let bytes = sender.next_frame().unwrap();
        let end = matches!(Frame::decode(&bytes).unwrap().body, Body::End {});
        result.push(bytes);
        if end {
            assert_eq!(sender.next_frame().unwrap_err(), Error::Consumed);
            return result;
        }
    }
}
#[test]
fn full_widths_long_unicode_and_all_facets_roundtrip_exactly() {
    let original = frames(page());
    assert_eq!(original.len(), 13); // header, entry, 5+5 facet frames, end
    let mut receiver = Receiver::new(label());
    for (index, bytes) in original.iter().enumerate() {
        assert!(bytes.len() <= MAX_FRAME_BYTES);
        let decoded = Frame::decode(bytes).unwrap();
        assert_eq!(decoded.encode().unwrap(), *bytes);
        let restored = receiver.accept(bytes).unwrap();
        if index + 1 < original.len() {
            assert!(restored.is_none());
        } else {
            let restored = restored.unwrap();
            assert_eq!(restored.entries[0].sequence, u64::MAX);
            assert_eq!(restored.entries[0].schema_version, u32::MAX);
            assert_eq!(restored.capture.expires_unix_ms, Some(u64::MAX));
            assert_eq!(restored.tables.len(), 300);
            assert_eq!(restored.endpoints.len(), 270);
            assert_eq!(frames(restored), original);
        }
    }
    assert_eq!(receiver.accept(&original[0]).unwrap_err(), Error::Consumed);
}
#[test]
fn header_is_not_permission_to_return_a_partial_or_empty_page() {
    let original = frames(page());
    for skip in 0..original.len() - 1 {
        let mut receiver = Receiver::new(label());
        for bytes in &original[..skip] {
            assert!(receiver.accept(bytes).unwrap().is_none());
        }
        assert!(receiver.accept(&original[skip + 1]).is_err());
        assert_eq!(
            receiver.accept(&original[skip]).unwrap_err(),
            Error::Consumed
        );
    }
    let mut receiver = Receiver::new(label());
    receiver.accept(&original[0]).unwrap();
    let end = Frame {
        version: VERSION,
        transfer: label(),
        index: 1,
        body: Body::End {},
    }
    .encode()
    .unwrap();
    assert_eq!(receiver.accept(&end).unwrap_err(), Error::Correlation);
}
#[test]
fn duplicate_reordered_foreign_and_repeated_header_frames_poison_receiver() {
    let original = frames(page());
    let mut foreign = Frame::decode(&original[1]).unwrap();
    foreign.transfer = Label::new("cd".repeat(32)).unwrap();
    let mut repeated_header = Frame::decode(&original[0]).unwrap();
    repeated_header.index = 1;
    for bad in [
        &original[0],
        &original[2],
        &foreign.encode().unwrap(),
        &repeated_header.encode().unwrap(),
    ] {
        let mut receiver = Receiver::new(label());
        receiver.accept(&original[0]).unwrap();
        assert!(receiver.accept(bad).is_err());
        assert_eq!(receiver.accept(&original[1]).unwrap_err(), Error::Consumed);
    }
}
#[test]
fn end_marker_is_required_for_an_actually_empty_snapshot() {
    let mut p = page();
    p.entries.clear();
    p.tables.clear();
    p.endpoints.clear();
    let original = frames(p);
    assert_eq!(original.len(), 2);
    let mut receiver = Receiver::new(label());
    assert!(receiver.accept(&original[0]).unwrap().is_none());
    let empty = receiver.accept(&original[1]).unwrap().unwrap();
    assert!(empty.entries.is_empty());
    assert_eq!(empty.total_matching, u64::MAX);
    // Empty selected entries do not erase total matching or persistence uncertainty.
    assert!(!empty.persistence_healthy);
}
#[test]
fn byte_item_text_bounds_refuse_without_delivering_or_retrying() {
    let mut p = page();
    p.tables = vec![String::new(); MAX_FACETS + 1];
    assert!(matches!(Sender::new(label(), p), Err(Error::Size)));
    let mut p = page();
    p.entries = vec![entry(); MAX_ENTRIES + 1];
    assert!(matches!(Sender::new(label(), p), Err(Error::Size)));
    let mut p = page();
    p.entries[0].fields_json = "x".repeat(MAX_TEXT_BYTES + 1);
    let mut sender = Sender::new(label(), p).unwrap();
    sender.next_frame().unwrap();
    assert!(sender.next_frame().is_err());
    assert_eq!(sender.next_frame().unwrap_err(), Error::Consumed);
    let mut receiver = Receiver::new(label());
    assert_eq!(
        receiver
            .accept(&vec![b' '; MAX_FRAME_BYTES + 1])
            .unwrap_err(),
        Error::Size
    );
    assert_eq!(
        receiver.accept(&frames(page())[0]).unwrap_err(),
        Error::Consumed
    );
    let original = frames(page());
    let mut receiver = Receiver::new(label());
    receiver.accept(&original[0]).unwrap();
    receiver.bytes = MAX_TRANSFER_BYTES - original[1].len() + 1;
    assert_eq!(receiver.accept(&original[1]).unwrap_err(), Error::Size);
}
#[test]
fn unknown_duplicate_missing_numeric_and_long_strings_are_rejected() {
    let original = frames(page());
    let header: Value = serde_json::from_slice(&original[0]).unwrap();
    for value in [
        json!(u64::MAX),
        json!("018446744073709551615"),
        json!("18446744073709551616"),
    ] {
        let mut bad = header.clone();
        bad["body"]["Header"]["latest_sequence"] = value;
        assert!(Frame::decode(&serde_json::to_vec(&bad).unwrap()).is_err());
    }
    for field in ["next_before", "capture", "entries"] {
        let mut bad = header.clone();
        bad["body"]["Header"].as_object_mut().unwrap().remove(field);
        assert!(Frame::decode(&serde_json::to_vec(&bad).unwrap()).is_err());
    }
    let mut bad = header.clone();
    bad["body"]["Header"]["owner"] = json!("private-path");
    assert!(Frame::decode(&serde_json::to_vec(&bad).unwrap()).is_err());
    let duplicate = String::from_utf8(original[0].clone()).unwrap().replacen(
        "\"index\":0",
        "\"index\":0,\"index\":0",
        1,
    );
    assert!(Frame::decode(duplicate.as_bytes()).is_err());
    let mut bad: Value = serde_json::from_slice(&original[1]).unwrap();
    bad["body"]["Entry"]["fields_json"] = json!(entry().fields_json); // old single-string shape is over 4 KiB
    assert!(Frame::decode(&serde_json::to_vec(&bad).unwrap()).is_err());
    let mut bad = Frame::decode(&original[2]).unwrap();
    bad.body = Body::Tables(vec!["x".into(); 65]);
    assert_eq!(bad.encode().unwrap_err(), Error::Size);
    let mut bad = Frame::decode(&original[0]).unwrap();
    bad.version = VERSION + 1;
    assert_eq!(bad.encode().unwrap_err(), Error::Version);
}
#[test]
fn wrong_counts_and_facet_order_do_not_resolve_to_a_page() {
    let original = frames(page());
    let mut first = Frame::decode(&original[0]).unwrap();
    if let Body::Header(h) = &mut first.body {
        h.tables += 1;
    }
    let mut receiver = Receiver::new(label());
    receiver.accept(&first.encode().unwrap()).unwrap();
    let mut rejected = false;
    for bytes in &original[1..] {
        match receiver.accept(bytes) {
            Ok(None) => {}
            Ok(Some(_)) => panic!("accepted incomplete snapshot"),
            Err(_) => {
                rejected = true;
                break;
            }
        }
    }
    assert!(rejected);
    let mut receiver = Receiver::new(label());
    receiver.accept(&original[0]).unwrap();
    let mut early = Frame::decode(&original[2]).unwrap();
    early.index = 1;
    assert_eq!(
        receiver.accept(&early.encode().unwrap()).unwrap_err(),
        Error::Correlation
    );
}

#[test]
fn frozen_cross_language_frames_preserve_original_values_and_spelling() {
    let frames: Vec<String> = serde_json::from_str(include_str!(
        "../../../../tests/fixtures/app/diagnostic-page-transfer-v1.json"
    ))
    .unwrap();
    let mut receiver = Receiver::new(label());
    let mut page = None;
    for text in &frames {
        assert_eq!(
            Frame::decode(text.as_bytes()).unwrap().encode().unwrap(),
            text.as_bytes()
        );
        if let Some(value) = receiver.accept(text.as_bytes()).unwrap() {
            assert!(page.is_none());
            page = Some(value);
        }
    }
    let mut sender = Sender::new(label(), page.unwrap()).unwrap();
    for text in frames {
        assert_eq!(sender.next_frame().unwrap(), text.as_bytes());
    }
}
