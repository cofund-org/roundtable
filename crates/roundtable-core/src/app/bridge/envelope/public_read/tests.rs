use super::super::*;
use super::{CHUNK_BYTES, MAX_AGREEMENT_BYTES};
use crate::app::local::Action;
use serde_json::{json, Value};
fn frames() -> Vec<Value> {
    serde_json::from_str(include_str!(
        "../../../../../tests/fixtures/app/app-public-read-v8.json"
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
fn public_read_canonical_frames_preserve_exact_values_and_correlate_all_fields() {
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
        let mut changed = q.clone();
        if let RequestBody::PublicRead { budget_ms, .. } = &mut changed.body {
            *budget_ms = Unsigned64::new(1)
        }
        assert_eq!(r.matches(&changed).unwrap_err(), Error::Correlation);
        if let RequestBody::PublicRead { now, .. } = &mut changed.body {
            *now = Unsigned64::new(0)
        }
        assert_eq!(r.matches(&changed).unwrap_err(), Error::Correlation);
        assert_eq!(
            Response::for_request(&q, response(if i == 0 { 1 } else { 0 }).body).unwrap_err(),
            Error::Correlation
        );
        for v in 1..8 {
            let mut q = q.clone();
            q.version = v;
            assert_eq!(q.encode().unwrap_err(), Error::Version);
            let mut r = r.clone();
            r.version = v;
            assert_eq!(r.encode().unwrap_err(), Error::Version);
        }
    }
}
#[test]
fn agreement_bytes_preserve_absence_empty_binary_and_existing_archive_bound() {
    assert_eq!(
        MAX_AGREEMENT_BYTES,
        crate::negotiation::Wire::byte_limit(7).unwrap()
    );
    for size in [
        0,
        1,
        256,
        CHUNK_BYTES - 1,
        CHUNK_BYTES,
        CHUNK_BYTES + 1,
        MAX_AGREEMENT_BYTES,
    ] {
        let bytes: Vec<u8> = (0..size).map(|i| i as u8).collect();
        let q = request(1);
        let reply = Response::for_request(
            &q,
            ResponseBody::PublicRead(Box::new(PublicReadResult::Agreement {
                bytes: Some(bytes.clone()),
            })),
        )
        .unwrap();
        let encoded = reply.encode().unwrap();
        let decoded = Response::decode(&encoded).unwrap();
        assert!(
            matches!(decoded.body,ResponseBody::PublicRead(value) if matches!(*value,PublicReadResult::Agreement{bytes:Some(ref actual)} if actual==&bytes))
        );
    }
    let reply = Response::for_request(
        &request(1),
        ResponseBody::PublicRead(Box::new(PublicReadResult::Agreement {
            bytes: Some(vec![0; MAX_AGREEMENT_BYTES + 1]),
        })),
    )
    .unwrap();
    assert!(reply.encode().is_err());
    for (i, expected) in [
        (1, None),
        (2, Some(vec![])),
        (3, Some(vec![0, 63, 128, 255])),
    ] {
        assert!(
            matches!(response(i).body,ResponseBody::PublicRead(value) if matches!(&*value,PublicReadResult::Agreement{bytes} if bytes==&expected))
        );
    }
}
#[test]
fn malformed_chunks_private_actions_missing_fields_and_owner_injection_refuse() {
    let original: Value = serde_json::from_slice(&response(3).encode().unwrap()).unwrap();
    for chunks in [
        json!([""]),
        json!(["0"]),
        json!(["FF"]),
        json!(["gg"]),
        json!(["00", "ff"]),
        json!(["00".repeat(CHUNK_BYTES + 1)]),
        json!(vec!["00".repeat(CHUNK_BYTES); 33]),
        json!([0]),
    ] {
        let mut v = original.clone();
        v["body"]["PublicRead"]["Agreement"]["bytes"] = chunks;
        assert!(Response::decode(&serde_json::to_vec(&v).unwrap()).is_err());
    }
    let mut v = original;
    v["body"]["PublicRead"]["Agreement"]
        .as_object_mut()
        .unwrap()
        .remove("bytes");
    assert!(Response::decode(&serde_json::to_vec(&v).unwrap()).is_err());
    let raw: Value = serde_json::from_slice(&request(0).encode().unwrap()).unwrap();
    for key in ["action", "now", "budget_ms"] {
        let mut v = raw.clone();
        v["body"]["PublicRead"].as_object_mut().unwrap().remove(key);
        assert!(Request::decode(&serde_json::to_vec(&v).unwrap()).is_err());
    }
    let mut v = raw.clone();
    v["body"]["PublicRead"]["owner"] = json!("wallet");
    assert!(Request::decode(&serde_json::to_vec(&v).unwrap()).is_err());
    for name in [
        "SoftwareCustodyWords",
        "Snapshot",
        "ReconcileHardware",
        "RejectFormation",
        "OpenProposal",
    ] {
        let mut v = raw.clone();
        v["body"]["PublicRead"]["action"] = json!(name);
        assert!(Request::decode(&serde_json::to_vec(&v).unwrap()).is_err());
    }
    let mut q = request(0);
    if let RequestBody::PublicRead { action, .. } = &mut q.body {
        *action = Action::SoftwareCustodyWords;
    }
    assert!(q.encode().is_err());
}
