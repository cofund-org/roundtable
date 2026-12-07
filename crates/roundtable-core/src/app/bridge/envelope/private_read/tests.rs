use super::super::*;
use serde_json::{json, Value};
fn frames() -> Vec<Value> {
    serde_json::from_str(include_str!(
        "../../../../../tests/fixtures/app/app-private-read-v11.json"
    ))
    .unwrap()
}
fn raw(i: usize, field: &str) -> Value {
    serde_json::from_str(frames()[i][field].as_str().unwrap()).unwrap()
}
fn request(i: usize) -> Request {
    Request::decode(frames()[i]["request"].as_str().unwrap().as_bytes()).unwrap()
}
fn response(i: usize) -> Response {
    Response::decode(frames()[i]["response"].as_str().unwrap().as_bytes()).unwrap()
}
#[test]
fn private_read_metadata_matches_independent_frames_without_serializing_words() {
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
        assert!(matches!(r.body, ResponseBody::PrivateReady {}));
        for version in 1..11 {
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
fn private_metadata_cannot_contain_words_or_a_retrieval_capability() {
    for field in ["words", "seed", "file", "reference", "owner", "delivered"] {
        for value in [
            json!(["not-a-real-secret"]),
            json!("not-a-real-secret"),
            json!(true),
        ] {
            let mut r = raw(0, "response");
            r["body"]["PrivateReady"][field] = value.clone();
            assert!(Response::decode(&serde_json::to_vec(&r).unwrap()).is_err());
            let mut q = raw(0, "request");
            q["body"]["PrivateRead"][field] = value;
            assert!(Request::decode(&serde_json::to_vec(&q).unwrap()).is_err());
        }
    }
    for body in [
        json!({"PrivateReady":null}),
        json!("PrivateReady"),
        json!({"SoftwareCustodyWords":{"words":[]}}),
    ] {
        let mut r = raw(0, "response");
        r["body"] = body;
        assert!(Response::decode(&serde_json::to_vec(&r).unwrap()).is_err());
    }
}
#[test]
fn private_read_cannot_smuggle_another_action_or_reset_original_request_fields() {
    for action in [
        json!("Snapshot"),
        json!("PublicAgreement"),
        json!("ReconcileHardware"),
        json!({"OpenProposal":{"txid":"ab".repeat(32)}}),
    ] {
        let mut q = raw(0, "request");
        q["body"]["PrivateRead"]["action"] = action;
        assert!(Request::decode(&serde_json::to_vec(&q).unwrap()).is_err());
    }
    for field in ["action", "now", "budget_ms"] {
        let mut q = raw(0, "request");
        q["body"]["PrivateRead"]
            .as_object_mut()
            .unwrap()
            .remove(field);
        assert!(Request::decode(&serde_json::to_vec(&q).unwrap()).is_err());
    }
    let r = response(0);
    for field in ["now", "budget_ms"] {
        let mut q = raw(0, "request");
        q["body"]["PrivateRead"][field] = json!("42");
        let q = Request::decode(&serde_json::to_vec(&q).unwrap()).unwrap();
        assert_eq!(r.matches(&q).unwrap_err(), Error::Correlation);
    }
    // Serde-compatible unit spelling canonicalizes without changing the action.
    let mut q = raw(0, "request");
    q["body"]["PrivateRead"]["action"] = json!({"SoftwareCustodyWords":null});
    assert_eq!(
        Request::decode(&serde_json::to_vec(&q).unwrap())
            .unwrap()
            .encode()
            .unwrap(),
        request(0).encode().unwrap()
    );
}
#[test]
fn private_ready_only_completes_its_original_private_request() {
    let q = request(0);
    let mut other = q.clone();
    other.body = RequestBody::PublicRead {
        action: app::local::Action::PublicAgreement,
        now: Unsigned64::new(0),
        budget_ms: Unsigned64::new(10000),
    };
    assert_eq!(
        Response::for_request(&other, ResponseBody::PrivateReady {}).unwrap_err(),
        Error::Correlation
    );
    let mut r = response(0);
    r.message = Unsigned64::new(2);
    assert_eq!(r.matches(&q).unwrap_err(), Error::Correlation);
    // No private payload is exposed by the public response type.
    assert_eq!(
        serde_json::to_value(ResponseBody::PrivateReady {}).unwrap(),
        json!({"PrivateReady":{}})
    );
}
