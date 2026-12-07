use super::super::*;
use serde_json::{json, Value};
fn rows() -> Vec<Value> {
    serde_json::from_str(include_str!(
        "../../../../../tests/fixtures/app/app-factory-setup-v18.json"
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
fn factory_setup_canonical_widths_and_version_gates() {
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
        for v in 1..18 {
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
fn factory_setup_private_authority_and_false_absence_claims_refuse() {
    for i in 0..8 {
        for field in ["action", "resources"] {
            let mut q = raw(i, "request");
            q["body"]["FactorySetup"]
                .as_object_mut()
                .unwrap()
                .remove(field);
            assert!(Request::decode(&serde_json::to_vec(&q).unwrap()).is_err());
        }
        let r = raw(i, "response");
        let name = r["body"]["FactorySetup"]
            .as_object()
            .unwrap()
            .keys()
            .next()
            .unwrap();
        for field in [
            "review",
            "decisions",
            "path",
            "descriptor",
            "retry",
            "empty",
            "not_started",
            "owner",
            "custody",
        ] {
            let mut bad = r.clone();
            bad["body"]["FactorySetup"][name][field] = json!(true);
            assert!(Response::decode(&serde_json::to_vec(&bad).unwrap()).is_err());
        }
    }
    for field in ["network", "create", "budget_ms"] {
        let mut q = raw(4, "request");
        q["body"]["FactorySetup"]["action"]["OpenDecisions"]
            .as_object_mut()
            .unwrap()
            .remove(field);
        assert!(Request::decode(&serde_json::to_vec(&q).unwrap()).is_err());
    }
}
#[test]
fn factory_setup_original_resource_action_and_retirement_are_bound() {
    for i in 0..8 {
        for j in 0..8 {
            assert_eq!(
                Response::for_request(&request(i), response(j).body).is_ok(),
                (i < 3 && j < 3)
                    || ((3..5).contains(&i) && (3..5).contains(&j))
                    || (i == 5 && j == 5)
                    || (i >= 6 && j >= 6)
            );
        }
    }
    let mut q = request(0);
    if let RequestBody::FactorySetup { resources, .. } = &mut q.body {
        *resources = Label::new("ef".repeat(32)).unwrap();
    }
    assert_eq!(response(0).matches(&q).unwrap_err(), Error::Correlation);
    let wrong = FactorySetupResult::AttemptStaged {
        retirement_id: Label::new("ef".repeat(32)).unwrap(),
    };
    assert_eq!(
        Response::for_request(&request(5), ResponseBody::FactorySetup(wrong)).unwrap_err(),
        Error::Correlation
    );
}
#[test]
fn factory_setup_bounds_reject_untrusted_retirement_and_clock_inputs() {
    for id in [
        "../private".to_owned(),
        "a".repeat(63),
        "A".repeat(64),
        "x".repeat(MAX_STRING_BYTES + 1),
    ] {
        let mut q = raw(5, "request");
        q["body"]["FactorySetup"]["action"]["StageAttempt"]["retirement_id"] = json!(id);
        assert!(Request::decode(&serde_json::to_vec(&q).unwrap()).is_err());
    }
    for budget in [json!("18446744073709551616"), json!(-1), json!(5)] {
        let mut q = raw(0, "request");
        q["body"]["FactorySetup"]["action"]["OpenInvitation"]["budget_ms"] = budget;
        assert!(Request::decode(&serde_json::to_vec(&q).unwrap()).is_err());
    }
    let mut q = raw(0, "request");
    q["body"]["FactorySetup"]["action"]["OpenInvitation"]["network"] = json!("Bitcoin");
    assert!(Request::decode(&serde_json::to_vec(&q).unwrap()).is_err());
}
