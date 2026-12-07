use super::super::*;
use crate::app::network::{RelayOperation, WalletOperation};
use serde_json::{json, Value};
fn frames() -> Vec<Value> {
    serde_json::from_str(include_str!(
        "../../../../../tests/fixtures/app/app-network-v4.json"
    ))
    .unwrap()
}
fn request(index: usize) -> Request {
    Request::decode(frames()[index]["request"].as_str().unwrap().as_bytes()).unwrap()
}
fn response(index: usize) -> Response {
    Response::decode(frames()[index]["response"].as_str().unwrap().as_bytes()).unwrap()
}
#[test]
fn independent_network_vectors_use_actual_shared_types_exact_widths_and_complete_snapshots() {
    assert_eq!(frames().len(), 8);
    for row in frames() {
        let query = Request::decode(row["request"].as_str().unwrap().as_bytes()).unwrap();
        let reply = Response::decode(row["response"].as_str().unwrap().as_bytes()).unwrap();
        assert_eq!(
            query.encode().unwrap(),
            row["request"].as_str().unwrap().as_bytes()
        );
        assert_eq!(
            reply.encode().unwrap(),
            row["response"].as_str().unwrap().as_bytes()
        );
        assert_eq!(
            query.correlation_digest().unwrap().as_str(),
            row["digest"].as_str().unwrap()
        );
        reply.matches(&query).unwrap();
    }
    assert!(matches!(
        request(3).body,
        RequestBody::Wallet {
            operation: WalletOperation::Recovery { stop_gap: u32::MAX },
            ..
        }
    ));
    assert!(matches!(
        request(4).body,
        RequestBody::Wallet {
            operation: WalletOperation::Chain {
                current_time_seconds: 9_007_199_254_740_993
            },
            ..
        }
    ));
    assert!(matches!(
        request(7).body,
        RequestBody::Relay {
            operation: RelayOperation::Deliver {
                budget_ms: u64::MAX,
                ..
            },
            ..
        }
    ));
}
#[test]
fn selected_review_chain_round_trips_at_full_width_and_requires_version_27() {
    let mut q = request(4);
    let RequestBody::Wallet { operation, .. } = &mut q.body else {
        unreachable!()
    };
    *operation = WalletOperation::ReviewChain {
        current_time_seconds: u64::MAX,
    };
    assert!(operation.scan_request().is_none());
    q.version = 27;
    let bytes = q.encode().unwrap();
    assert_eq!(Request::decode(&bytes).unwrap().encode().unwrap(), bytes);
    q.version = 26;
    assert_eq!(q.encode().unwrap_err(), Error::Version);
}

#[test]
fn earlier_versions_cannot_request_or_return_network_work() {
    for index in [0, 7] {
        for version in [1, 2, 3] {
            let mut q = request(index);
            q.version = version;
            assert_eq!(q.encode().unwrap_err(), Error::Version);
            let mut r = response(index);
            r.version = version;
            assert_eq!(r.encode().unwrap_err(), Error::Version);
        }
    }
}
#[test]
fn network_bounds_unknown_authority_and_incomplete_or_coerced_values_refuse() {
    let raw: Value = serde_json::from_slice(&request(7).encode().unwrap()).unwrap();
    for bad in [
        json!(0),
        json!("01"),
        json!("18446744073709551616"),
        json!("-1"),
        json!(null),
    ] {
        let mut v = raw.clone();
        v["body"]["Relay"]["operation"]["Deliver"]["budget_ms"] = bad;
        assert!(Request::decode(&serde_json::to_vec(&v).unwrap()).is_err());
    }
    for field in ["budget_ms", "electrum_endpoint"] {
        let mut v = raw.clone();
        v["body"]["Relay"]["operation"]["Deliver"]
            .as_object_mut()
            .unwrap()
            .remove(field);
        assert!(Request::decode(&serde_json::to_vec(&v).unwrap()).is_err());
    }
    for field in ["owner", "deadline", "route", "retry"] {
        let mut v = raw.clone();
        v["body"]["Relay"][field] = json!("untrusted");
        assert!(Request::decode(&serde_json::to_vec(&v).unwrap()).is_err());
    }
    let mut q = request(0);
    if let RequestBody::Wallet { endpoint, .. } = &mut q.body {
        *endpoint = "x".repeat(MAX_STRING_BYTES + 1);
    }
    assert!(q.encode().is_err());
    for depth in [json!(-1), json!(4294967296u64), json!("20"), json!(1.5)] {
        let mut v: Value = serde_json::from_slice(&request(2).encode().unwrap()).unwrap();
        v["body"]["Wallet"]["operation"]["Recovery"]["stop_gap"] = depth;
        assert!(Request::decode(&serde_json::to_vec(&v).unwrap()).is_err());
    }
}
#[test]
fn every_network_input_is_bound_and_reply_families_cannot_be_substituted() {
    for index in [0, 2, 4, 6, 7] {
        let original = request(index);
        let mut changed = original.clone();
        match &mut changed.body {
            RequestBody::Wallet {
                endpoint,
                operation,
                ..
            } => {
                endpoint.push_str("/changed");
                *operation = WalletOperation::Chain {
                    current_time_seconds: 0,
                };
            }
            RequestBody::Relay { operation, now } => {
                *operation = RelayOperation::Deliver {
                    budget_ms: 1,
                    electrum_endpoint: None,
                };
                *now = Unsigned64::new(0);
            }
            _ => panic!(),
        }
        assert_ne!(
            original.correlation_digest().unwrap(),
            changed.correlation_digest().unwrap()
        );
        assert_eq!(
            response(index).matches(&changed).unwrap_err(),
            Error::Correlation
        );
    }
    assert_eq!(
        Response::for_request(&request(0), response(5).body).unwrap_err(),
        Error::Correlation
    );
    assert_eq!(
        Response::for_request(&request(5), response(0).body).unwrap_err(),
        Error::Correlation
    );
}

#[test]
fn signing_continuation_is_versioned_correlated_and_carries_no_new_authority() {
    let mut q = request(7);
    q.version = VERSION;
    let RequestBody::Relay { operation, .. } = &mut q.body else {
        panic!()
    };
    *operation = RelayOperation::ContinueSigning;
    let bytes = q.encode().unwrap();
    assert_eq!(Request::decode(&bytes).unwrap().encode().unwrap(), bytes);
    let mut drive = q.clone();
    let RequestBody::Relay { operation, .. } = &mut drive.body else {
        panic!()
    };
    *operation = RelayOperation::Drive;
    assert_ne!(
        q.correlation_digest().unwrap(),
        drive.correlation_digest().unwrap()
    );
    let mut old = q.clone();
    old.version = 19;
    assert_eq!(old.encode().unwrap_err(), Error::Version);
    let raw: Value = serde_json::from_slice(&bytes).unwrap();
    for field in ["owner", "deadline", "budget_ms", "act", "manifest"] {
        let mut bad = raw.clone();
        bad["body"]["Relay"][field] = json!("forged");
        assert!(Request::decode(&serde_json::to_vec(&bad).unwrap()).is_err());
    }
}

#[test]
fn signing_ready_hint_defaults_closed_and_never_coerces_values() {
    let mut r = response(7);
    r.version = VERSION;
    let ResponseBody::Relay(snapshot) = &mut r.body else {
        panic!()
    };
    assert!(!snapshot.work.signing_continuation_ready);
    snapshot.work.signing_continuation_ready = true;
    let bytes = r.encode().unwrap();
    assert_eq!(Response::decode(&bytes).unwrap().encode().unwrap(), bytes);
    let raw: Value = serde_json::from_slice(&bytes).unwrap();
    for bad_value in [json!(null), json!("true"), json!(1), json!({})] {
        let mut bad = raw.clone();
        bad["body"]["Relay"]["work"]["signing_continuation_ready"] = bad_value;
        assert!(Response::decode(&serde_json::to_vec(&bad).unwrap()).is_err());
    }
}

#[test]
fn public_inbox_continuation_is_versioned_correlated_and_carries_no_new_authority() {
    let mut q = request(7);
    q.version = VERSION;
    let RequestBody::Relay { operation, .. } = &mut q.body else {
        panic!()
    };
    *operation = RelayOperation::ContinuePublicInbox;
    let bytes = q.encode().unwrap();
    assert_eq!(Request::decode(&bytes).unwrap().encode().unwrap(), bytes);
    let mut drive = q.clone();
    let RequestBody::Relay { operation, .. } = &mut drive.body else {
        panic!()
    };
    *operation = RelayOperation::Drive;
    assert_ne!(
        q.correlation_digest().unwrap(),
        drive.correlation_digest().unwrap()
    );
    let mut old = q.clone();
    old.version = 20;
    assert_eq!(old.encode().unwrap_err(), Error::Version);
    let raw: Value = serde_json::from_slice(&bytes).unwrap();
    for field in ["owner", "deadline", "budget_ms", "act", "manifest"] {
        let mut bad = raw.clone();
        bad["body"]["Relay"][field] = json!("forged");
        assert!(Request::decode(&serde_json::to_vec(&bad).unwrap()).is_err());
    }
}

#[test]
fn public_inbox_ready_hint_defaults_closed_and_never_coerces_values() {
    let mut r = response(7);
    r.version = VERSION;
    let ResponseBody::Relay(snapshot) = &mut r.body else {
        panic!()
    };
    assert!(!snapshot.work.public_inbox_continuation_ready);
    snapshot.work.public_inbox_continuation_ready = true;
    let bytes = r.encode().unwrap();
    assert_eq!(Response::decode(&bytes).unwrap().encode().unwrap(), bytes);
    let raw: Value = serde_json::from_slice(&bytes).unwrap();
    for bad_value in [json!(null), json!("true"), json!(1), json!({})] {
        let mut bad = raw.clone();
        bad["body"]["Relay"]["work"]["public_inbox_continuation_ready"] = bad_value;
        assert!(Response::decode(&serde_json::to_vec(&bad).unwrap()).is_err());
    }
}

#[test]
fn wallet_poll_context_and_payment_diagnostics_require_version_25() {
    let mut q = request(0);
    q.version = 25;
    let RequestBody::Wallet {
        operation, context, ..
    } = &mut q.body
    else {
        panic!()
    };
    *operation = WalletOperation::Poll;
    *context = Some(app::diagnostic::OperationContext {
        operation_id: "wallet-operation".into(),
        parent_operation_id: Some("worker".into()),
        root_operation_id: Some("root".into()),
        trigger: "scheduled".into(),
    });
    let bytes = q.encode().unwrap();
    assert_eq!(Request::decode(&bytes).unwrap().encode().unwrap(), bytes);
    q.version = 24;
    assert_eq!(q.encode().unwrap_err(), Error::Version);
    let mut r = response(0);
    r.version = 25;
    r.body = ResponseBody::Failure {
        operation_id: "prepare".into(),
        failure: Some(Diagnostic {
            reason: CommandFailureReason::DustAmount,
            stage: DiagnosticStage::BuildCandidate,
        }),
    };
    assert!(Response::decode(&r.encode().unwrap()).is_ok());
    r.version = 24;
    assert_eq!(r.encode().unwrap_err(), Error::Version);
}
