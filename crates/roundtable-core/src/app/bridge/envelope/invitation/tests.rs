use super::super::*;
use serde_json::{json, Value};

fn rows() -> Vec<Value> {
    serde_json::from_str(include_str!(
        "../../../../../tests/fixtures/app/app-invitation-v13.json"
    ))
    .unwrap()
}
fn request(i: usize) -> Request {
    Request::decode(rows()[i]["request"].as_str().unwrap().as_bytes()).unwrap()
}
fn response(i: usize) -> Response {
    Response::decode(rows()[i]["response"].as_str().unwrap().as_bytes()).unwrap()
}

#[test]
fn all_invitation_actions_match_exact_shared_values_and_canonical_hashes() {
    assert_eq!(rows().len(), 19);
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
        for version in 1..13 {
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
fn invitation_required_keys_resource_kinds_and_untrusted_authority_are_refused() {
    for (i, row) in rows().iter().enumerate() {
        let q: Value = serde_json::from_str(row["request"].as_str().unwrap()).unwrap();
        for field in ["action", "resources", "now", "budget_ms"] {
            let mut v = q.clone();
            v["body"]["Invitation"]
                .as_object_mut()
                .unwrap()
                .remove(field);
            assert!(Request::decode(&serde_json::to_vec(&v).unwrap()).is_err());
        }
        let mut changed = request(i);
        let RequestBody::Invitation { resources, .. } = &mut changed.body else {
            unreachable!()
        };
        *resources = if resources.is_some() {
            None
        } else {
            Some(Label::new("56".repeat(32)).unwrap())
        };
        assert_eq!(changed.encode().unwrap_err(), Error::Identity);
        for field in [
            "owner",
            "target_path",
            "custody",
            "native_handle",
            "retry_permission",
        ] {
            let mut v = q.clone();
            v["body"]["Invitation"][field] = json!(true);
            assert!(Request::decode(&serde_json::to_vec(&v).unwrap()).is_err());
        }
    }
}
#[test]
fn installation_and_no_refusal_are_distinct_original_request_results() {
    let mut r = response(8);
    let ResponseBody::Invitation(v) = &mut r.body else {
        unreachable!()
    };
    *v = Box::new(InvitationResult::Installed {
        decision_id: Label::new("ab".repeat(32)).unwrap(),
    });
    assert_eq!(r.matches(&request(8)).unwrap_err(), Error::Correlation);
    let RequestBody::Invitation { action, .. } = request(15).body else {
        unreachable!()
    };
    assert!(action.passive());
    assert!(!InvitationAction::Retire.passive());
}
#[test]
fn invitation_bounds_and_optional_absence_never_turn_into_success() {
    for bad in [
        json!(1),
        json!("01"),
        json!("-1"),
        json!("18446744073709551616"),
    ] {
        let mut q: Value = serde_json::from_str(rows()[1]["request"].as_str().unwrap()).unwrap();
        q["body"]["Invitation"]["action"]["StartCheck"]["episode_id"] = bad;
        assert!(Request::decode(&serde_json::to_vec(&q).unwrap()).is_err());
    }
    let mut v: Value = serde_json::from_str(rows()[7]["response"].as_str().unwrap()).unwrap();
    v["body"]["Invitation"]["Pending"]
        .as_object_mut()
        .unwrap()
        .remove("pending");
    assert!(Response::decode(&serde_json::to_vec(&v).unwrap()).is_err());
    let mut v = response(9);
    let ResponseBody::Invitation(facts) = &mut v.body else {
        unreachable!()
    };
    let InvitationResult::Notifications(snapshot) = facts.as_mut() else {
        unreachable!()
    };
    snapshot.records = vec![snapshot.records[0].clone(); MAX_COLLECTION_ITEMS + 1];
    assert_eq!(v.encode().unwrap_err(), Error::Malformed);
    let mut v: Value = serde_json::from_str(rows()[8]["response"].as_str().unwrap()).unwrap();
    v["body"]["Invitation"]["Installed"]["session"] = json!("copied");
    assert!(Response::decode(&serde_json::to_vec(&v).unwrap()).is_err());
}
