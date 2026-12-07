use super::super::*;
use serde_json::{json, Value};
fn rows() -> Vec<Value> {
    serde_json::from_str(include_str!(
        "../../../../../tests/fixtures/app/app-session-lifecycle-v17.json"
    ))
    .unwrap()
}
fn request(i: usize) -> Request {
    Request::decode(rows()[i]["request"].as_str().unwrap().as_bytes()).unwrap()
}
fn response(i: usize) -> Response {
    Response::decode(rows()[i]["response"].as_str().unwrap().as_bytes()).unwrap()
}
fn raw(i: usize, part: &str) -> Value {
    serde_json::from_str(rows()[i][part].as_str().unwrap()).unwrap()
}
#[test]
fn lifecycle_exact_frames_widths_and_versions() {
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
        for v in 1..17 {
            let mut old = q.clone();
            old.version = v;
            assert_eq!(old.encode().unwrap_err(), Error::Version);
            let mut old = r.clone();
            old.version = v;
            assert_eq!(old.encode().unwrap_err(), Error::Version);
        }
    }
}
#[test]
fn lifecycle_missing_fields_private_authority_and_false_absence_claims_refuse() {
    for i in 0..6 {
        for field in ["action", "resources", "now"] {
            let mut q = raw(i, "request");
            q["body"]["SessionLifecycle"]
                .as_object_mut()
                .unwrap()
                .remove(field);
            assert!(Request::decode(&serde_json::to_vec(&q).unwrap()).is_err());
        }
        let r = raw(i, "response");
        let name = r["body"]["SessionLifecycle"]
            .as_object()
            .unwrap()
            .keys()
            .next()
            .unwrap();
        for field in [
            "session",
            "custody",
            "path",
            "retry",
            "empty",
            "not_started",
            "owner",
            "consent",
        ] {
            let mut bad = r.clone();
            bad["body"]["SessionLifecycle"][name][field] = json!(true);
            assert!(Response::decode(&serde_json::to_vec(&bad).unwrap()).is_err());
        }
    }
    for field in [
        "network",
        "wallet_kind",
        "name",
        "own_label",
        "members",
        "threshold",
        "formation",
        "wallet",
    ] {
        let mut q = raw(2, "request");
        q["body"]["SessionLifecycle"]["action"]["CreateSoftware"]
            .as_object_mut()
            .unwrap()
            .remove(field);
        assert!(Request::decode(&serde_json::to_vec(&q).unwrap()).is_err());
    }
}
#[test]
fn lifecycle_result_and_original_resource_correlation_are_exact() {
    for i in 0..6 {
        for j in 0..6 {
            assert_eq!(
                Response::for_request(&request(i), response(j).body).is_ok(),
                (i < 2 && j < 2)
                    || ((2..5).contains(&i) && (2..5).contains(&j))
                    || (i == 5 && j == 5)
            );
        }
    }
    let mut q = request(0);
    if let RequestBody::SessionLifecycle { resources, .. } = &mut q.body {
        *resources = Label::new("cd".repeat(32)).unwrap();
    }
    assert_eq!(response(0).matches(&q).unwrap_err(), Error::Correlation);
}
#[test]
fn lifecycle_bounded_intent_preserves_native_validation_responsibility() {
    for field in ["formation", "wallet"] {
        let mut q = raw(2, "request");
        q["body"]["SessionLifecycle"]["action"]["CreateSoftware"][field] =
            json!(vec!["wss://r"; MAX_COLLECTION_ITEMS + 1]);
        assert!(Request::decode(&serde_json::to_vec(&q).unwrap()).is_err());
    }
    let mut q = raw(2, "request");
    q["body"]["SessionLifecycle"]["action"]["CreateSoftware"]["name"] =
        json!("x".repeat(MAX_STRING_BYTES + 1));
    assert!(Request::decode(&serde_json::to_vec(&q).unwrap()).is_err());
    let mut q = raw(2, "request");
    q["body"]["SessionLifecycle"]["action"]["CreateSoftware"]["members"] = json!(4294967296u64);
    assert!(Request::decode(&serde_json::to_vec(&q).unwrap()).is_err());
    let mut q = raw(2, "request");
    q["body"]["SessionLifecycle"]["action"]["CreateSoftware"]["network"] = json!("Bitcoin");
    assert!(Request::decode(&serde_json::to_vec(&q).unwrap()).is_err());
}
