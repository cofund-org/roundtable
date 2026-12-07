use super::*;
use serde_json::{json, Value};

fn request(command: app::Command) -> Request {
    let command = Command::try_from(command).unwrap();
    let review = command
        .needs_review()
        .then(|| Label::new("12".repeat(32)).unwrap());
    Request {
        version: VERSION,
        channel: Label::new("34".repeat(32)).unwrap(),
        message: Unsigned64::new(u64::MAX),
        body: RequestBody::Execute {
            operation_id: "op\0exact".into(),
            command,
            review,
        },
    }
}
fn response(request: &Request) -> Response {
    Response::for_request(
        request,
        ResponseBody::Command {
            outcome: Outcome {
                operation_id: "op\0exact".into(),
                status: CommandStatus::NeedsReconcile,
                txid: None,
                refresh_pending: true,
                execution_generation: Some(u64::MAX),
                invocation: CommandInvocation::MayHaveStarted,
                signed: Some(true),
            },
            failure: Some(Diagnostic {
                reason: CommandFailureReason::StorageUnavailable,
                stage: DiagnosticStage::Approve,
            }),
        },
    )
    .unwrap()
}
fn wire(value: Value) -> Vec<u8> {
    serde_json::to_vec(&value).unwrap()
}

#[test]
fn all_commands_preserve_native_identity_and_exact_amounts() {
    let commands = [
        app::Command::PreparePayment {
            recipient: "recipient λ".into(),
            amount_sat: u64::MAX,
            fee_rate_sat_per_vb: 0,
            endpoint: "ssl://example:50002".into(),
        },
        app::Command::PrepareReplacement {
            parent_txid: "12".repeat(32),
            recipient: "recipient".into(),
            amount_sat: (1 << 53) + 1,
            fee_rate_sat_per_vb: u64::MAX,
            endpoint: "ssl://example".into(),
        },
        app::Command::Decline,
        app::Command::Approve {
            endpoint: "backend".into(),
            acknowledgement: Some("exact acknowledgement".into()),
        },
        app::Command::Resume {
            endpoint: "backend".into(),
            acknowledgement: None,
        },
        app::Command::Republish {
            txid: "ab".repeat(32),
        },
    ];
    for original in commands {
        let native = serde_json::to_vec(&original).unwrap();
        let digest = app::request_digest(&native, Some([7; 32]));
        let request = request(original.clone());
        let bytes = request.encode().unwrap();
        let restored = Request::decode(&bytes).unwrap();
        let RequestBody::Execute { command, .. } = restored.body else {
            panic!()
        };
        let returned = app::Command::from(command);
        assert_eq!(returned, original);
        assert_eq!(serde_json::to_vec(&returned).unwrap(), native);
        assert_eq!(
            app::request_digest(&serde_json::to_vec(&returned).unwrap(), Some([7; 32])),
            digest
        );
    }
}
#[test]
fn command_64_bit_numbers_and_incomplete_or_unknown_fields_refuse() {
    let original = request(app::Command::PreparePayment {
        recipient: "r".into(),
        amount_sat: u64::MAX,
        fee_rate_sat_per_vb: 1,
        endpoint: "e".into(),
    });
    let value: Value = serde_json::from_slice(&original.encode().unwrap()).unwrap();
    assert_eq!(
        value["body"]["Execute"]["command"]["PreparePayment"]["amount_sat"],
        u64::MAX.to_string()
    );
    for invalid in [
        json!(0),
        json!(1),
        json!(u64::MAX),
        json!("01"),
        json!("+1"),
        json!("1e1"),
        json!("18446744073709551616"),
        json!(null),
    ] {
        let mut bad = value.clone();
        bad["body"]["Execute"]["command"]["PreparePayment"]["amount_sat"] = invalid;
        assert!(Request::decode(&wire(bad)).is_err());
    }
    for key in ["version", "message", "channel", "body"] {
        let mut bad = value.clone();
        bad.as_object_mut().unwrap().remove(key);
        assert!(Request::decode(&wire(bad)).is_err());
    }
    let mut bad = value.clone();
    bad["body"]["Execute"]
        .as_object_mut()
        .unwrap()
        .remove("review");
    assert!(Request::decode(&wire(bad)).is_err());
    let mut bad = value.clone();
    bad["body"]["Execute"]["unexpected"] = json!(null);
    assert!(Request::decode(&wire(bad)).is_err());
    let mut bad = value.clone();
    bad["version"] = json!(VERSION + 1);
    assert_eq!(Request::decode(&wire(bad)).unwrap_err(), Error::Version);
    let mut bad = value.clone();
    bad["message"] = json!("0");
    assert_eq!(Request::decode(&wire(bad)).unwrap_err(), Error::Identity);
    let mut bad = value;
    bad["body"]["Execute"]["review"] = json!("12".repeat(32));
    assert_eq!(Request::decode(&wire(bad)).unwrap_err(), Error::Identity);
}
#[test]
fn known_and_escaped_duplicate_keys_and_nested_duplicates_refuse() {
    let req = request(app::Command::Decline);
    let text = String::from_utf8(req.encode().unwrap()).unwrap();
    for prefix in [r#"{"version":1,"#, r#"{"\u0076ersion":1,"#] {
        assert_eq!(
            Request::decode(format!("{prefix}{}", &text[1..]).as_bytes()).unwrap_err(),
            Error::Malformed
        );
    }
    let nested = text.replace(
        "\"operation_id\":",
        "\"operation_id\":\"different\",\"operation_id\":",
    );
    assert_eq!(
        Request::decode(nested.as_bytes()).unwrap_err(),
        Error::Malformed
    );
    assert!(Request::decode(format!("{text} null").as_bytes()).is_err());
}
#[test]
fn reply_preserves_independent_durable_facts_and_redacts_diagnostics() {
    let request = request(app::Command::Decline);
    for status in [
        CommandStatus::NotFound,
        CommandStatus::Completed,
        CommandStatus::NeedsReconcile,
        CommandStatus::DeclineNotSaved,
        CommandStatus::ApprovalNotSaved,
    ] {
        for invocation in [
            CommandInvocation::NotStarted,
            CommandInvocation::MayHaveStarted,
            CommandInvocation::Completed,
        ] {
            for signed in [None, Some(false), Some(true)] {
                let native = app::CommandOutcome {
                    operation_id: "op\0exact".into(),
                    status,
                    txid: Some("ab".repeat(32)),
                    refresh_pending: true,
                    execution_generation: Some(u64::MAX),
                    invocation,
                    signed,
                };
                let result = Response::for_request(
                    &request,
                    ResponseBody::Command {
                        outcome: native.clone().into(),
                        failure: Some(
                            app::CommandFailure {
                                reason: CommandFailureReason::Unknown,
                                stage: "/private/key/bearer-secret".into(),
                            }
                            .into(),
                        ),
                    },
                )
                .unwrap();
                let bytes = result.encode().unwrap();
                assert!(!String::from_utf8_lossy(&bytes).contains("bearer-secret"));
                let ResponseBody::Command { outcome, failure } =
                    Response::decode(&bytes).unwrap().body
                else {
                    panic!()
                };
                assert_eq!(app::CommandOutcome::from(outcome), native);
                assert_eq!(failure.unwrap().stage, DiagnosticStage::Unknown);
            }
        }
    }
    let value: Value = serde_json::from_slice(&response(&request).encode().unwrap()).unwrap();
    for key in [
        "invocation",
        "signed",
        "execution_generation",
        "txid",
        "refresh_pending",
    ] {
        let mut bad = value.clone();
        bad["body"]["Command"]["outcome"]
            .as_object_mut()
            .unwrap()
            .remove(key);
        assert!(Response::decode(&wire(bad)).is_err(), "missing {key}");
    }
}
#[test]
fn byte_shape_string_collection_and_depth_bounds_refuse_without_truncation() {
    let request = request(app::Command::Decline);
    let mut bytes = request.encode().unwrap();
    bytes.resize(MAX_REQUEST_BYTES, b' ');
    assert!(Request::decode(&bytes).is_ok());
    bytes.push(b' ');
    assert_eq!(Request::decode(&bytes).unwrap_err(), Error::Size);
    assert_eq!(
        Response::decode(&vec![b' '; MAX_RESPONSE_BYTES + 1]).unwrap_err(),
        Error::Size
    );
    let max = vec![0; MAX_COLLECTION_ITEMS];
    assert!(bounds::decode::<Value>(&wire(json!(max)), MAX_RESPONSE_BYTES).is_ok());
    assert!(bounds::decode::<Value>(
        &wire(json!(vec![0; MAX_COLLECTION_ITEMS + 1])),
        MAX_RESPONSE_BYTES
    )
    .is_err());
    assert!(bounds::decode::<Value>(
        &wire(json!("a".repeat(MAX_STRING_BYTES))),
        MAX_RESPONSE_BYTES
    )
    .is_ok());
    assert!(bounds::decode::<Value>(
        &wire(json!("é".repeat(MAX_STRING_BYTES / 2 + 1))),
        MAX_RESPONSE_BYTES
    )
    .is_err());
    let depth = |n| format!("{}null{}", "[".repeat(n), "]".repeat(n));
    assert!(bounds::decode::<Value>(depth(MAX_DEPTH).as_bytes(), MAX_RESPONSE_BYTES).is_ok());
    assert!(bounds::decode::<Value>(depth(MAX_DEPTH + 1).as_bytes(), MAX_RESPONSE_BYTES).is_err());
    let many = json!(vec![vec![0; 256]; 128]);
    assert!(bounds::decode::<Value>(&wire(many), MAX_RESPONSE_BYTES).is_err());
    for raw in [b"1.0".as_slice(), b"-0", b"-1", b"4294967296"] {
        assert!(bounds::decode::<Value>(raw, MAX_RESPONSE_BYTES).is_err());
    }
    assert_eq!(
        bounds::serialize_limit(&"a".repeat(50), 10).unwrap_err(),
        Error::Size
    );
}
#[test]
fn changed_review_payload_channel_id_operation_and_kind_cannot_match_a_reply() {
    let owner = OwnerGeneration::from_fresh_id([1; 32]).unwrap();
    let request = request(app::Command::Decline);
    let response = response(&request);
    let mut pending = Pending::new(request.clone(), owner).unwrap();
    let mut wrong = response.clone();
    wrong.channel = Label::new("56".repeat(32)).unwrap();
    assert_eq!(
        pending.accept(wrong, owner).unwrap_err(),
        Error::Correlation
    );
    let mut wrong = response.clone();
    wrong.message = Unsigned64::new(1);
    assert_eq!(
        pending.accept(wrong, owner).unwrap_err(),
        Error::Correlation
    );
    let mut altered = request.clone();
    if let RequestBody::Execute { review, .. } = &mut altered.body {
        *review = Some(Label::new("78".repeat(32)).unwrap());
    }
    let mut wrong = response.clone();
    wrong.request = altered.correlation_digest().unwrap();
    assert_eq!(
        pending.accept(wrong, owner).unwrap_err(),
        Error::Correlation
    );
    let mut wrong = response.clone();
    if let ResponseBody::Command { outcome, .. } = &mut wrong.body {
        outcome.operation_id = "other".into();
    }
    assert_eq!(
        pending.accept(wrong, owner).unwrap_err(),
        Error::Correlation
    );
    let mut wrong = response.clone();
    wrong.request = Label::new("ab".repeat(32)).unwrap();
    assert_eq!(
        pending.accept(wrong, owner).unwrap_err(),
        Error::Correlation
    );
    assert!(pending.accept(response.clone(), owner).is_ok());
    assert_eq!(
        pending.accept(response, owner).unwrap_err(),
        Error::Consumed
    );
}
#[test]
fn retired_or_replaced_owners_cannot_regain_delivery_from_old_audits() {
    let owner = OwnerGeneration::from_fresh_id([1; 32]).unwrap();
    let other = OwnerGeneration::from_fresh_id([2; 32]).unwrap();
    let request = request(app::Command::Decline);
    let response = response(&request);
    let mut pending = Pending::new(request.clone(), owner).unwrap();
    pending.retire();
    assert_eq!(
        pending.accept(response.clone(), owner).unwrap_err(),
        Error::Retired
    );
    let mut pending = Pending::new(request, owner).unwrap();
    assert_eq!(
        pending.accept(response.clone(), other).unwrap_err(),
        Error::Retired
    );
    assert_eq!(pending.accept(response, owner).unwrap_err(), Error::Retired);
}
#[test]
fn malformed_message_errors_never_include_supplied_sensitive_text() {
    let mut value: Value =
        serde_json::from_slice(&request(app::Command::Decline).encode().unwrap()).unwrap();
    value["body"]["Execute"]["secret/path/key"] = json!("bearer-secret");
    let error = Request::decode(&wire(value)).unwrap_err().to_string();
    for text in ["secret", "path", "key", "bearer"] {
        assert!(!error.contains(text));
    }
    assert!(Label::new("AB".repeat(32)).is_err());
    assert!(Label::new("f".repeat(63)).is_err());
}

#[test]
fn exchange_bounds_outstanding_requests_and_never_reuses_ids_or_a_retired_owner() {
    let owner = OwnerGeneration::from_fresh_id([1; 32]).unwrap();
    let label = Label::new("12".repeat(32)).unwrap();
    let mut exchange = Exchange::new(label.clone(), owner).unwrap();
    let too_large = RequestBody::Execute {
        operation_id: "op".into(),
        command: Command::PreparePayment {
            recipient: "r".into(),
            amount_sat: Unsigned64::new(1),
            fee_rate_sat_per_vb: Unsigned64::new(1),
            endpoint: "e".repeat(app::MAX_COMMAND_BYTES + 1),
        },
        review: None,
    };
    assert_eq!(exchange.issue(too_large).unwrap_err(), Error::Size);
    assert!(exchange.pending.is_empty());
    assert_eq!(exchange.next, 1);
    let mut issued = Vec::new();
    for n in 1..=MAX_PENDING_REQUESTS {
        let r = exchange
            .issue(RequestBody::Outcome {
                operation_id: "op\0exact".into(),
            })
            .unwrap();
        assert_eq!(r.message.get(), n as u64);
        issued.push(r);
    }
    assert_eq!(
        exchange.issue(RequestBody::Projection).unwrap_err(),
        Error::Capacity
    );
    // Replies can arrive in reverse order. The same reply cannot release a slot twice.
    let reply = response(issued.last().unwrap());
    assert!(exchange.accept(reply.clone(), owner).is_ok());
    assert_eq!(
        exchange.accept(reply, owner).unwrap_err(),
        Error::Correlation
    );
    let next = exchange.issue(RequestBody::Projection).unwrap();
    assert_eq!(next.message.get(), 65);
    exchange.retire();
    assert_eq!(
        exchange.issue(RequestBody::Projection).unwrap_err(),
        Error::Retired
    );
    assert_eq!(
        exchange.accept(response(&issued[0]), owner).unwrap_err(),
        Error::Retired
    );
    let mut exhausted = Exchange::new(label, owner).unwrap();
    exhausted.next = u64::MAX;
    assert_eq!(
        exhausted
            .issue(RequestBody::Projection)
            .unwrap()
            .message
            .get(),
        u64::MAX
    );
    assert_eq!(
        exhausted.issue(RequestBody::Projection).unwrap_err(),
        Error::Exhausted
    );
}

#[test]
fn independent_canonical_frames_and_request_hashes_match_frozen_vectors() {
    let cases: Vec<serde_json::Value> = serde_json::from_str(include_str!(
        "../../../../tests/fixtures/app/envelopes-v1.json"
    ))
    .unwrap();
    for case in cases {
        let bytes = case["request"].as_str().unwrap().as_bytes();
        let request = Request::decode(bytes).unwrap();
        assert_eq!(request.encode().unwrap(), bytes);
        assert_eq!(
            request.correlation_digest().unwrap().as_str(),
            case["digest"].as_str().unwrap()
        );
        let bytes = case["response"].as_str().unwrap().as_bytes();
        let response = Response::decode(bytes).unwrap();
        assert_eq!(response.encode().unwrap(), bytes);
        assert!(response.matches(&request).is_ok());
    }
}

#[test]
fn independent_kotlin_command_cases_preserve_canonical_bytes_and_hashes() {
    let fixtures: Vec<Value> = serde_json::from_str(include_str!(
        "../../../../tests/fixtures/app/commands-v1.json"
    ))
    .unwrap();
    assert_eq!(fixtures.len(), 36);
    for fixture in fixtures {
        let request_bytes = fixture["request"].as_str().unwrap().as_bytes();
        let request = Request::decode(request_bytes).unwrap();
        assert_eq!(request.encode().unwrap(), request_bytes);
        assert_eq!(
            request.correlation_digest().unwrap().as_str(),
            fixture["digest"].as_str().unwrap()
        );
        let response_bytes = fixture["response"].as_str().unwrap().as_bytes();
        let response = Response::decode(response_bytes).unwrap();
        assert_eq!(response.encode().unwrap(), response_bytes);
        response.matches(&request).unwrap();
    }
}

#[test]
fn serde_unit_variant_object_spelling_canonicalizes_without_adding_authority() {
    let request = request(app::Command::Decline);
    let canonical = String::from_utf8(request.encode().unwrap()).unwrap();
    let alternate = canonical.replace("\"Decline\"", "{\"Decline\":null}");
    assert_eq!(
        Request::decode(alternate.as_bytes())
            .unwrap()
            .encode()
            .unwrap(),
        canonical.as_bytes()
    );
    let mut query = request;
    query.body = RequestBody::Projection;
    let canonical = String::from_utf8(query.encode().unwrap()).unwrap();
    let alternate = canonical.replace("\"Projection\"", "{\"Projection\":null}");
    assert_eq!(
        Request::decode(alternate.as_bytes())
            .unwrap()
            .encode()
            .unwrap(),
        canonical.as_bytes()
    );
}

#[test]
fn screen_review_and_failure_frames_match_independent_v2_vectors() {
    let cases: Vec<Value> = serde_json::from_str(include_str!(
        "../../../../tests/fixtures/app/app-reads-v2.json"
    ))
    .unwrap();
    assert_eq!(cases.len(), 7);
    for case in cases {
        let request = Request::decode(case["request"].as_str().unwrap().as_bytes()).unwrap();
        assert_eq!(
            String::from_utf8(request.encode().unwrap()).unwrap(),
            case["request"]
        );
        assert_eq!(
            request.correlation_digest().unwrap().as_str(),
            case["digest"]
        );
        let response = Response::decode(case["response"].as_str().unwrap().as_bytes()).unwrap();
        assert_eq!(
            String::from_utf8(response.encode().unwrap()).unwrap(),
            case["response"]
        );
        response.matches(&request).unwrap();
        let mut old = request.clone();
        old.version = 1;
        assert_eq!(old.encode().unwrap_err(), Error::Version);
        let mut bad = response.clone();
        bad.message = Unsigned64::new(42);
        assert_eq!(bad.matches(&request).unwrap_err(), Error::Correlation);
    }
}
#[test]
fn screen_states_and_nullable_read_facts_cannot_be_fabricated_by_omission() {
    let cases: Vec<Value> = serde_json::from_str(include_str!(
        "../../../../tests/fixtures/app/app-reads-v2.json"
    ))
    .unwrap();
    for case in &cases {
        let mut request: Value = serde_json::from_str(case["request"].as_str().unwrap()).unwrap();
        let kind = request["body"]
            .as_object()
            .unwrap()
            .keys()
            .next()
            .unwrap()
            .clone();
        let keys: Vec<_> = request["body"][&kind]
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        for key in keys {
            let mut bad = request.clone();
            bad["body"][&kind].as_object_mut().unwrap().remove(&key);
            assert!(Request::decode(&wire(bad)).is_err());
        }
        if kind == "Screen" {
            request["body"][&kind]["now"] = json!(1);
            assert!(Request::decode(&wire(request)).is_err());
        }
    }
    for (index, kind, key, flag) in [
        (1, "Ready", "projection", true),
        (2, "Pending", "snapshot", false),
    ] {
        let mut value: Value =
            serde_json::from_str(cases[index]["response"].as_str().unwrap()).unwrap();
        let state = &mut value["body"]["Screen"][kind];
        if kind == "Ready" {
            state[key]["snapshot"]["storage_pending"] = json!(flag);
        } else {
            state[key]["storage_pending"] = json!(flag);
        }
        assert_eq!(Response::decode(&wire(value)).unwrap_err(), Error::Identity);
    }
    for (index, kind, key) in [(3, "Prepared", "review"), (5, "Failure", "failure")] {
        let mut value: Value =
            serde_json::from_str(cases[index]["response"].as_str().unwrap()).unwrap();
        value["body"][kind].as_object_mut().unwrap().remove(key);
        assert!(Response::decode(&wire(value)).is_err());
    }
}
#[test]
fn read_reply_kinds_and_operation_ids_never_cross_correlate() {
    let label = Label::new("34".repeat(32)).unwrap();
    let request = Request {
        version: VERSION,
        channel: label,
        message: Unsigned64::new(1),
        body: RequestBody::Preparation {
            operation_id: "original".into(),
        },
    };
    assert_eq!(
        Response::for_request(
            &request,
            ResponseBody::Failure {
                operation_id: "original".into(),
                failure: None
            }
        )
        .unwrap_err(),
        Error::Correlation
    );
    assert_eq!(
        Response::for_request(
            &request,
            ResponseBody::Prepared {
                operation_id: "different".into(),
                review: None
            }
        )
        .unwrap_err(),
        Error::Correlation
    );
    let original = Response::for_request(
        &request,
        ResponseBody::Prepared {
            operation_id: "original".into(),
            review: None,
        },
    )
    .unwrap();
    let mut pending =
        Pending::new(request, OwnerGeneration::from_fresh_id([1; 32]).unwrap()).unwrap();
    assert!(pending
        .accept(
            original.clone(),
            OwnerGeneration::from_fresh_id([1; 32]).unwrap()
        )
        .is_ok());
    assert_eq!(
        pending
            .accept(original, OwnerGeneration::from_fresh_id([1; 32]).unwrap())
            .unwrap_err(),
        Error::Consumed
    );
}
