use super::*;
use crate::app::failure::{ExecutionStatus, OperationFailure};
use serde_json::{json, Value};
fn frames() -> Vec<Value> {
    serde_json::from_str(include_str!(
        "../../../../tests/fixtures/app/app-failures-v5.json"
    ))
    .unwrap()
}
fn request(row: &Value) -> Request {
    Request::decode(row["request"].as_str().unwrap().as_bytes()).unwrap()
}
fn response(row: &Value) -> Response {
    Response::decode(row["response"].as_str().unwrap().as_bytes()).unwrap()
}
#[test]
fn every_closed_failure_roundtrips_independent_canonical_frames() {
    assert_eq!(frames().len(), 16);
    for row in frames() {
        let q = request(&row);
        let r = response(&row);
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
        for version in 1..5 {
            let mut old = r.clone();
            old.version = version;
            assert_eq!(old.encode().unwrap_err(), Error::Version);
            let raw = row["response"]
                .as_str()
                .unwrap()
                .replace("\"version\":5", &format!("\"version\":{version}"));
            assert_eq!(
                Response::decode(raw.as_bytes()).unwrap_err(),
                Error::Version
            );
        }
    }
    assert!(matches!(
        response(&frames()[9]).body,
        ResponseBody::Fault(OperationFailure::Execution {
            status: ExecutionStatus::Canceled
        })
    ));
}
#[test]
fn faults_cannot_smuggle_text_authority_missing_fields_or_unknown_statuses() {
    for fault in [
        json!("private error text"),
        json!({"Database": "private"}),
        json!({"Execution": {}}),
        json!({"Execution":{"status":"NotStarted"}}),
        json!({"Execution":{"status":"Deferred","retry":true}}),
        json!({"Execution":{"status":"Deadline","details":"private"}}),
        json!({"Execution":{"status":"Canceled","invocation":"NotInvoked"}}),
        json!({"WrongRoundtableFile":{}}),
        json!({"WrongRoundtableFile":{"found_table":1}}),
        json!({"WrongRoundtableFile":{"found_table":true,"path":"private"}}),
    ] {
        let mut raw: Value =
            serde_json::from_str(frames()[0]["response"].as_str().unwrap()).unwrap();
        raw["body"]["Fault"] = fault;
        assert_eq!(
            Response::decode(&serde_json::to_vec(&raw).unwrap()).unwrap_err(),
            Error::Malformed
        );
    }
}
#[test]
fn fault_requires_exact_request_and_live_owner_and_consumes_only_once() {
    let row = &frames()[0];
    let q = request(row);
    let r = response(row);
    let owner = OwnerGeneration::from_fresh_id([1; 32]).unwrap();
    let other = OwnerGeneration::from_fresh_id([2; 32]).unwrap();
    let mut pending = Pending::new(q.clone(), owner).unwrap();
    for which in 0..4 {
        let mut bad = r.clone();
        match which {
            0 => bad.channel = Label::new("b".repeat(64)).unwrap(),
            1 => bad.message = Unsigned64::new(2),
            2 => bad.request = Label::new("c".repeat(64)).unwrap(),
            _ => bad.version = 4,
        }
        assert!(pending.accept(bad, owner).is_err());
    }
    pending.accept(r.clone(), owner).unwrap();
    assert_eq!(
        pending.accept(r.clone(), owner).unwrap_err(),
        Error::Consumed
    );
    let mut ended = Pending::new(q.clone(), owner).unwrap();
    assert_eq!(ended.accept(r.clone(), other).unwrap_err(), Error::Retired);
    assert_eq!(ended.accept(r.clone(), owner).unwrap_err(), Error::Retired);
    let mut altered = q;
    altered.body = RequestBody::Projection;
    assert_eq!(r.matches(&altered).unwrap_err(), Error::Correlation);
}
#[test]
fn faults_are_distinct_from_command_receipts_for_all_request_families() {
    for source in [
        include_str!("../../../../tests/fixtures/app/envelopes-v1.json"),
        include_str!("../../../../tests/fixtures/app/commands-v1.json"),
        include_str!("../../../../tests/fixtures/app/app-reads-v2.json"),
        include_str!("../../../../tests/fixtures/app/app-archives-v3.json"),
        include_str!("../../../../tests/fixtures/app/app-network-v4.json"),
    ] {
        for row in serde_json::from_str::<Vec<Value>>(source).unwrap() {
            let mut q = request(&row);
            q.version = VERSION;
            let reply = Response::for_request(
                &q,
                ResponseBody::Fault(OperationFailure::Execution {
                    status: ExecutionStatus::NeedsReconcile,
                }),
            )
            .unwrap();
            assert!(matches!(reply.body, ResponseBody::Fault(_)));
            assert!(!String::from_utf8(reply.encode().unwrap())
                .unwrap()
                .contains("invocation"));
        }
    }
}
