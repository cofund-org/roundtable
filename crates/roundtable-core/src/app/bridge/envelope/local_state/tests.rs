use super::super::*;
use crate::app::local::{Action, ProposalQuery, StateResult};
use serde_json::{json, Value};
fn frames() -> Vec<Value> {
    serde_json::from_str(include_str!(
        "../../../../../tests/fixtures/app/app-local-state-v7.json"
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
fn canonical_state_frames_preserve_all_actions_results_and_original_budget_fields() {
    assert_eq!(frames().len(), 13);
    let mut passive = 0;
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
        if let RequestBody::LocalState {
            action,
            budget_ms,
            now,
        } = &q.body
        {
            assert_eq!(now.get(), u64::MAX);
            assert_eq!(action.passive(), budget_ms.is_some());
            passive += usize::from(action.passive());
        }
    }
    assert_eq!(passive, 2);
    assert!(matches!(
        request(8).body,
        RequestBody::LocalState {
            action: Action::AcknowledgeClosures {
                high_water: u64::MAX
            },
            ..
        }
    ));
    assert!(matches!(
        request(12).body,
        RequestBody::LocalState {
            action: Action::DiscardPreparation {
                incarnation: u64::MAX,
                ..
            },
            ..
        }
    ));
    assert!(
        matches!(response(5).body,ResponseBody::LocalState(r) if matches!(&*r,StateResult::Repair{status} if status.evidence==u32::MAX))
    );
}
#[test]
fn private_opaque_device_families_and_injected_owners_never_enter_state_requests() {
    let excluded = [
        Action::SoftwareCustodyWords,
        Action::PublicDescriptors,
        Action::PublicAgreement,
        Action::InvitationDiagnostics,
        Action::OpenProposal {
            txid: "a".repeat(64),
        },
        Action::QueryProposals {
            query: ProposalQuery::Page {
                cursor: None,
                limit: 32,
            },
        },
        Action::ProjectScreen {
            selected_txid: None,
        },
    ];
    for action in excluded {
        let mut q = request(9);
        q.body = RequestBody::LocalState {
            action,
            now: Unsigned64::new(0),
            budget_ms: Some(Unsigned64::new(1)),
        };
        assert!(q.encode().is_err());
    }
    let raw: Value = serde_json::from_slice(&request(0).encode().unwrap()).unwrap();
    for action in [
        json!("SoftwareCustodyWords"),
        json!("PublicDescriptors"),
        json!("PublicAgreement"),
        json!("InvitationDiagnostics"),
        json!({"OpenProposal":{"txid":"a".repeat(64)}}),
        json!({"QueryProposals":{"query":{"Page":{"cursor":null,"limit":32}}}}),
        json!({"ProjectScreen":{"selected_txid":null}}),
        json!({"ReadHardware":{"query":"Seat"}}),
        json!("ReconcileHardware"),
    ] {
        let mut v = raw.clone();
        v["body"]["LocalState"]["action"] = action;
        assert!(Request::decode(&serde_json::to_vec(&v).unwrap()).is_err());
    }
    for key in ["now", "budget_ms"] {
        let mut v = raw.clone();
        v["body"]["LocalState"].as_object_mut().unwrap().remove(key);
        assert!(Request::decode(&serde_json::to_vec(&v).unwrap()).is_err());
    }
    let mut v = raw.clone();
    v["body"]["LocalState"]["owner"] = json!("wallet");
    assert!(Request::decode(&serde_json::to_vec(&v).unwrap()).is_err());
    for i in 0..13 {
        let mut q = request(i);
        if let RequestBody::LocalState { budget_ms, .. } = &mut q.body {
            *budget_ms = if budget_ms.is_some() {
                None
            } else {
                Some(Unsigned64::new(1))
            };
        }
        assert_eq!(q.encode().unwrap_err(), Error::Malformed);
    }
    let mut q = request(0);
    if let RequestBody::LocalState {
        action: Action::ApproveFormation { candidate_id },
        ..
    } = &mut q.body
    {
        *candidate_id = "x".repeat(MAX_STRING_BYTES + 1);
    }
    assert!(q.encode().is_err());
}
#[test]
fn state_result_kind_versions_and_every_captured_request_value_remain_correlated() {
    for i in 0..13 {
        for v in 1..7 {
            let mut q = request(i);
            q.version = v;
            assert_eq!(q.encode().unwrap_err(), Error::Version);
            let mut r = response(i);
            r.version = v;
            assert_eq!(r.encode().unwrap_err(), Error::Version);
        }
        assert_eq!(
            Response::for_request(&request(i), response(if i == 5 { 0 } else { 5 }).body)
                .unwrap_err(),
            Error::Correlation
        );
        let q = request(i);
        let mut changed = q.clone();
        if let RequestBody::LocalState { now, .. } = &mut changed.body {
            *now = Unsigned64::new(0)
        }
        assert_eq!(
            response(i).matches(&changed).unwrap_err(),
            Error::Correlation
        );
    }
    for i in [9, 10] {
        let mut q = request(i);
        if let RequestBody::LocalState { budget_ms, .. } = &mut q.body {
            *budget_ms = Some(Unsigned64::new(42));
        }
        assert_eq!(response(i).matches(&q).unwrap_err(), Error::Correlation);
    }
    let mut raw: Value = serde_json::from_slice(&request(8).encode().unwrap()).unwrap();
    raw["body"]["LocalState"]["action"]["AcknowledgeClosures"]["high_water"] = json!(42);
    assert!(Request::decode(&serde_json::to_vec(&raw).unwrap()).is_err());
}
#[test]
fn only_a_post_quantum_snapshot_carries_its_own_facts() {
    use crate::app::observations::{PostQuantumNewKey, PostQuantumWallet};
    let index = (0..frames().len())
        .find(|i| {
            matches!(&response(*i).body, ResponseBody::LocalState(r)
                if matches!(r.as_ref(), StateResult::Snapshot { .. }))
        })
        .unwrap();
    // Every existing snapshot omits the field, so its bytes are unchanged.
    let raw = frames()[index]["response"].as_str().unwrap().to_owned();
    assert!(!raw.contains("post_quantum"));
    let mut r = response(index);
    let ResponseBody::LocalState(result) = &mut r.body else {
        unreachable!()
    };
    let StateResult::Snapshot { snapshot } = result.as_mut() else {
        unreachable!()
    };
    assert_eq!(snapshot.post_quantum, None);
    let facts = PostQuantumWallet {
        receive_position: 7,
        receive_moved_by: Some(2),
        signs_statefully: false,
        new_key: Some(PostQuantumNewKey::Restore),
        read_only: false,
        sweep_wanted: false,
        compromised_seats: vec![],
    };
    snapshot.post_quantum = Some(facts.clone());
    let bytes = r.encode().unwrap();
    let text = std::str::from_utf8(&bytes).unwrap();
    assert!(text.contains(r#""post_quantum":{"receive_position":7,"receive_moved_by":2,"signs_statefully":false,"new_key":"Restore","read_only":false,"sweep_wanted":false}"#));
    let again = Response::decode(&bytes).unwrap();
    assert_eq!(again.encode().unwrap(), bytes);
    let ResponseBody::LocalState(result) = again.body else {
        unreachable!()
    };
    let StateResult::Snapshot { snapshot } = *result else {
        unreachable!()
    };
    assert_eq!(snapshot.post_quantum, Some(facts));
}
