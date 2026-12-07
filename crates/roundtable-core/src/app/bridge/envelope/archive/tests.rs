use super::super::*;
use serde_json::{json, Value};
fn frames() -> Vec<Value> {
    serde_json::from_str(include_str!(
        "../../../../../tests/fixtures/app/app-archives-v3.json"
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
fn archive_vectors_preserve_original_action_widths_snapshot_and_digest() {
    assert_eq!(frames().len(), 4);
    for row in frames() {
        let request_bytes = row["request"].as_str().unwrap().as_bytes();
        let response_bytes = row["response"].as_str().unwrap().as_bytes();
        let request = Request::decode(request_bytes).unwrap();
        let response = Response::decode(response_bytes).unwrap();
        assert_eq!(request.encode().unwrap(), request_bytes);
        assert_eq!(response.encode().unwrap(), response_bytes);
        assert_eq!(
            request.correlation_digest().unwrap().as_str(),
            row["digest"].as_str().unwrap()
        );
        response.matches(&request).unwrap();
    }
}
#[test]
fn archive_v1_v2_are_never_silently_upgraded() {
    for version in [1, 2] {
        let mut query = request(0);
        query.version = version;
        assert_eq!(query.encode().unwrap_err(), Error::Version);
        let mut reply = response(0);
        reply.version = version;
        assert_eq!(reply.encode().unwrap_err(), Error::Version);
    }
}
#[test]
fn archive_file_action_and_time_are_part_of_original_request() {
    let query = request(0);
    let RequestBody::Archive { file, action, now } = query.body.clone() else {
        panic!()
    };
    for changed in [
        RequestBody::Archive {
            file: Label::new("ab".repeat(32)).unwrap(),
            action: action.clone(),
            now,
        },
        RequestBody::Archive {
            file: file.clone(),
            action: ArchiveAction::ExportRecovery,
            now,
        },
        RequestBody::Archive {
            file,
            action,
            now: Unsigned64::new(0),
        },
    ] {
        let changed = Request {
            body: changed,
            ..query.clone()
        };
        assert_ne!(
            query.correlation_digest().unwrap(),
            changed.correlation_digest().unwrap()
        );
        assert_eq!(
            response(0).matches(&changed).unwrap_err(),
            Error::Correlation
        );
    }
}
#[test]
fn archive_receipts_cannot_substitute_a_file_or_another_result_class() {
    let query = request(0);
    for body in [
        response(3).body,
        ResponseBody::Archive {
            file: Label::new("ab".repeat(32)).unwrap(),
            result: ArchiveResult::Saved,
        },
    ] {
        assert_eq!(
            Response::for_request(&query, body).unwrap_err(),
            Error::Correlation
        );
    }
    assert_eq!(
        Response::for_request(&request(3), response(0).body).unwrap_err(),
        Error::Correlation
    );
}
#[test]
fn archive_paths_descriptors_unknown_fields_and_coerced_numbers_refuse() {
    let source: Value = serde_json::from_str(frames()[0]["request"].as_str().unwrap()).unwrap();
    for (key, value) in [
        ("path", json!("/tmp/archive")),
        ("descriptor", json!(7)),
        ("unknown", json!(null)),
        ("now", json!(1)),
        ("file", json!("/tmp/archive")),
    ] {
        let mut bad = source.clone();
        bad["body"]["Archive"][key] = value;
        assert!(Request::decode(&serde_json::to_vec(&bad).unwrap()).is_err());
    }
    for value in [json!(-1), json!(256), json!("1"), json!(1.5)] {
        let mut bad = source.clone();
        bad["body"]["Archive"]["action"]["WriteInvitation"]["seat"] = value;
        assert!(Request::decode(&serde_json::to_vec(&bad).unwrap()).is_err());
    }
    for key in ["file", "action", "now"] {
        let mut bad = source.clone();
        bad["body"]["Archive"].as_object_mut().unwrap().remove(key);
        assert!(Request::decode(&serde_json::to_vec(&bad).unwrap()).is_err());
    }
}
