use super::*;
use serde_json::{json, Value};
fn rows() -> Vec<Value> {
    serde_json::from_str(include_str!(
        "../../../../../tests/fixtures/app/app-diagnostics-v19.json"
    ))
    .unwrap()
}
fn request(i: usize) -> Request {
    Request::decode(rows()[i]["request"].as_str().unwrap().as_bytes()).unwrap()
}
fn response(i: usize) -> Response {
    Response::decode(rows()[i]["response"].as_str().unwrap().as_bytes()).unwrap()
}
fn frames(q: &Request) -> Vec<Vec<u8>> {
    let data: Vec<String> = serde_json::from_str(include_str!(
        "../../../../../tests/fixtures/app/diagnostic-page-transfer-v1.json"
    ))
    .unwrap();
    data.iter()
        .map(|s| {
            let mut f = transfer::Frame::decode(s.as_bytes()).unwrap();
            f.transfer = q.correlation_digest().unwrap();
            f.encode().unwrap()
        })
        .collect()
}
#[test]
fn diagnostic_exact_shapes_widths_digests_and_version_gates() {
    for (i, row) in rows().iter().enumerate() {
        let q = request(i);
        let r = response(i);
        assert_eq!(
            q.encode().unwrap(),
            row["request"].as_str().unwrap().as_bytes()
        );
        assert_eq!(
            r.encode().unwrap(),
            row["response"].as_str().unwrap().as_bytes()
        );
        assert_eq!(
            q.correlation_digest().unwrap().as_str(),
            row["digest"].as_str().unwrap()
        );
        r.matches(&q).unwrap();
        for v in 1..19 {
            let mut old = q.clone();
            old.version = v;
            assert_eq!(old.encode().unwrap_err(), Error::Version);
            let mut old = r.clone();
            old.version = v;
            assert_eq!(old.encode().unwrap_err(), Error::Version);
        }
    }
    let RequestBody::Diagnostic {
        action: DiagnosticAction::Query { query },
        ..
    } = request(1).body
    else {
        panic!()
    };
    assert_eq!(query.since_unix_ms, Some(u64::MAX));
    assert_eq!(query.before, Some(u64::MAX));
    assert!(query.since_unix_ms > query.until_unix_ms); // existing empty-intersection semantics
}
#[test]
fn diagnostic_invalid_query_capture_flush_and_authority_refuse() {
    let raw = rows()[0]["request"].as_str().unwrap().to_owned();
    let base: Value = serde_json::from_str(&raw).unwrap();
    for field in [
        "minimum_level",
        "table_context",
        "endpoint",
        "search",
        "operation_id",
        "txid",
        "scheme",
        "run_id",
        "since_unix_ms",
        "until_unix_ms",
        "before",
        "after",
    ] {
        let mut q = base.clone();
        q["body"]["Diagnostic"]["action"]["Query"]["query"]
            .as_object_mut()
            .unwrap()
            .remove(field);
        assert!(
            Request::decode(&serde_json::to_vec(&q).unwrap()).is_err(),
            "{field}"
        );
    }
    for (key, value) in [
        ("limit", json!(0)),
        ("limit", json!(101)),
        ("limit", json!(u32::MAX)),
        ("before", json!(1)),
        ("before", json!("18446744073709551616")),
        ("search", json!("x".repeat(4097))),
    ] {
        let mut q = base.clone();
        q["body"]["Diagnostic"]["action"]["Query"]["query"][key] = value;
        assert!(Request::decode(&serde_json::to_vec(&q).unwrap()).is_err());
    }
    for action in [
        DiagnosticAction::Query {
            query: Query {
                limit: 100,
                before: Some(1),
                after: Some(2),
                ..Default::default()
            },
        },
        DiagnosticAction::Export {
            query: Query {
                limit: 100,
                before: Some(1),
                ..Default::default()
            },
        },
        DiagnosticAction::Capture {
            level: Level::Warn,
            table_context: None,
            categories: vec![],
        },
        DiagnosticAction::Flush { timeout_ms: 2001 },
    ] {
        let mut q = request(0);
        if let RequestBody::Diagnostic { action: a, .. } = &mut q.body {
            *a = action;
        }
        assert!(q.encode().is_err());
    }
    assert!(Request::decode(
        raw.replace("\"limit\":100", "\"limit\":100,\"limit\":100")
            .as_bytes()
    )
    .is_err());
    for field in [
        "path", "owner", "journal", "files", "retry", "durable", "witness",
    ] {
        let mut r: Value = serde_json::from_str(rows()[6]["response"].as_str().unwrap()).unwrap();
        r["body"]["Diagnostic"]["Export"][field] = json!(true);
        assert!(Response::decode(&serde_json::to_vec(&r).unwrap()).is_err());
    }
}
#[test]
fn diagnostic_correlates_resources_result_kind_capture_level_and_transfer() {
    for i in 0..9 {
        for j in 0..9 {
            let same = (i == j) || (i >= 7 && j >= 7);
            assert_eq!(
                Response::for_request(&request(i), response(j).body).is_ok(),
                same,
                "{i}/{j}"
            );
        }
    }
    let mut q = request(0);
    if let RequestBody::Diagnostic { resources, .. } = &mut q.body {
        *resources = Label::new("ef".repeat(32)).unwrap();
    }
    assert_eq!(response(0).matches(&q).unwrap_err(), Error::Correlation);
}
#[test]
fn diagnostic_delivery_requires_complete_original_frames_and_result() {
    let q = request(0);
    let data = frames(&q);
    let mut delivery = DiagnosticPageDelivery::new(q.clone()).unwrap();
    for (i, frame) in data.iter().enumerate() {
        assert_eq!(delivery.accept_frame(frame).unwrap(), i + 1 == data.len());
    }
    let page = delivery.finish(&response(0)).unwrap();
    assert_eq!(page.entries[0].sequence, u64::MAX);
    assert_eq!(page.tables.len(), 65);
    assert!(DiagnosticPageDelivery::new(q.clone())
        .unwrap()
        .finish(&response(0))
        .is_err());
    for n in 0..data.len() {
        let mut d = DiagnosticPageDelivery::new(q.clone()).unwrap();
        for f in &data[..n] {
            d.accept_frame(f).unwrap();
        }
        assert!(d.finish(&response(0)).is_err());
    }
    for bad in [
        response(1),
        Response::for_request(
            &q,
            ResponseBody::Diagnostic(DiagnosticResult::PageFrames {
                transfer: q.correlation_digest().unwrap(),
                frame_count: 8,
            }),
        )
        .unwrap(),
    ] {
        let mut d = DiagnosticPageDelivery::new(q.clone()).unwrap();
        for f in &data {
            d.accept_frame(f).unwrap();
        }
        assert!(d.finish(&bad).is_err());
    }
}
#[test]
fn diagnostic_delivery_poisoned_by_duplicate_foreign_and_after_end_frames() {
    let q = request(0);
    let data = frames(&q);
    for bad in [
        data[0].clone(),
        data[2].clone(),
        frames(&request(1))[1].clone(),
    ] {
        let mut d = DiagnosticPageDelivery::new(q.clone()).unwrap();
        d.accept_frame(&data[0]).unwrap();
        assert!(d.accept_frame(&bad).is_err());
        assert_eq!(d.accept_frame(&data[1]).unwrap_err(), Error::Consumed);
        assert!(d.finish(&response(0)).is_err());
    }
    let mut d = DiagnosticPageDelivery::new(q).unwrap();
    for f in &data {
        d.accept_frame(f).unwrap();
    }
    assert_eq!(d.accept_frame(&data[0]).unwrap_err(), Error::Consumed);
    assert!(d.finish(&response(0)).is_err());
}
