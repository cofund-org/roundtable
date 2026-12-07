use super::super::*;
use crate::app::local::Action;
use serde_json::{json, Value};
fn frames() -> Vec<Value> {
    serde_json::from_str(include_str!(
        "../../../../../tests/fixtures/app/app-opening-v9.json"
    ))
    .unwrap()
}
fn request(i: usize) -> Request {
    Request::decode(frames()[i]["request"].as_str().unwrap().as_bytes()).unwrap()
}
fn response(i: usize) -> Response {
    Response::decode(frames()[i]["response"].as_str().unwrap().as_bytes()).unwrap()
}
#[test]
fn opening_frames_preserve_original_states_exact_integers_and_request_binding() {
    for (i, row) in frames().iter().enumerate() {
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
        for field in ["txid", "now", "budget"] {
            let mut changed = q.clone();
            if let RequestBody::Opening {
                action,
                now,
                budget_ms,
            } = &mut changed.body
            {
                match field {
                    "txid" => {
                        *action = Action::OpenProposal {
                            txid: "cd".repeat(32),
                        }
                    }
                    "now" => *now = Unsigned64::new(2),
                    _ => *budget_ms = Unsigned64::new(2),
                }
            }
            assert_eq!(r.matches(&changed).unwrap_err(), Error::Correlation);
        }
        let wrong = Request {
            body: RequestBody::Opening {
                action: Action::OpenProposal {
                    txid: "cd".repeat(32),
                },
                now: Unsigned64::new(0),
                budget_ms: Unsigned64::new(10_000),
            },
            ..q.clone()
        };
        assert_eq!(
            Response::for_request(&wrong, r.body.clone()).unwrap_err(),
            Error::Correlation
        );
        for version in 1..9 {
            let mut old = q.clone();
            old.version = version;
            assert_eq!(old.encode().unwrap_err(), Error::Version);
            let mut old = r.clone();
            old.version = version;
            assert_eq!(old.encode().unwrap_err(), Error::Version);
        }
    }
}
#[test]
fn opening_requests_reject_other_actions_missing_fields_and_owner_injection() {
    let raw: Value = serde_json::from_str(frames()[0]["request"].as_str().unwrap()).unwrap();
    for action in [
        json!("SoftwareCustodyWords"),
        json!("Snapshot"),
        json!("ReconcileHardware"),
        json!({"OpenProposal":{"txid":"invalid"}}),
    ] {
        let mut v = raw.clone();
        v["body"]["Opening"]["action"] = action;
        assert!(Request::decode(&serde_json::to_vec(&v).unwrap()).is_err());
    }
    for field in ["action", "now", "budget_ms"] {
        let mut v = raw.clone();
        v["body"]["Opening"].as_object_mut().unwrap().remove(field);
        assert!(Request::decode(&serde_json::to_vec(&v).unwrap()).is_err());
    }
    let mut v = raw;
    v["body"]["Opening"]["owner"] = json!("foreground");
    assert!(Request::decode(&serde_json::to_vec(&v).unwrap()).is_err());
    let mut q = request(0);
    if let RequestBody::Opening { action, .. } = &mut q.body {
        *action = Action::SoftwareCustodyWords;
    }
    assert!(q.encode().is_err());
}
#[test]
fn opening_results_refuse_omitted_states_and_inconsistent_transaction_or_review_facts() {
    let raw: Value = serde_json::from_str(frames()[1]["response"].as_str().unwrap()).unwrap();
    for field in [
        "txid",
        "settled",
        "detail",
        "review",
        "needs_wallet_refresh",
    ] {
        let mut v = raw.clone();
        v["body"]["Opening"].as_object_mut().unwrap().remove(field);
        assert!(Response::decode(&serde_json::to_vec(&v).unwrap()).is_err());
    }
    for case in 0..9 {
        let mut v = raw.clone();
        let body = &mut v["body"]["Opening"];
        match case {
            0 => body["settled"] = json!(true),
            1 => body["detail"] = Value::Null,
            2 => body["needs_wallet_refresh"] = json!(true),
            3 => body["txid"] = json!("cd".repeat(32)),
            4 => body["detail"]["motion"]["txid"] = json!("cd".repeat(32)),
            5 => body["review"]["payment"]["txid"] = json!("cd".repeat(32)),
            6 => body["review"]["detail"] = Value::Null,
            7 => body["review"]["detail"]["motion"]["txid"] = json!("cd".repeat(32)),
            _ => body["review"]["reference"] = json!("fake handle"),
        }
        assert!(
            Response::decode(&serde_json::to_vec(&v).unwrap()).is_err(),
            "case {case}"
        );
    }
    let mut v: Value = serde_json::from_str(frames()[0]["response"].as_str().unwrap()).unwrap();
    v["body"]["Opening"]["needs_wallet_refresh"] = json!(true);
    assert!(Response::decode(&serde_json::to_vec(&v).unwrap()).is_err());
}
