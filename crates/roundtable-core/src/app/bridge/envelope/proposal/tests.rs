use super::super::*;
use crate::app::local::{ProposalQuery, ProposalQueryResult};
use serde_json::{json, Value};
fn frames() -> Vec<Value> {
    serde_json::from_str(include_str!(
        "../../../../../tests/fixtures/app/app-proposals-v6.json"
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
fn canonical_query_frames_keep_actual_shared_results_and_full_precision() {
    assert_eq!(frames().len(), 5);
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
    }
    assert!(
        matches!(request(1).body,RequestBody::ProposalQuery{query:ProposalQuery::Window{limit:u32::MAX,..},now} if now.get()==u64::MAX)
    );
    assert!(
        matches!(response(0).body,ResponseBody::ProposalQuery(r) if matches!(&*r,ProposalQueryResult::Page{page} if page.revision==u64::MAX))
    );
}
#[test]
fn versions_missing_fields_coerced_values_and_injected_owner_refuse() {
    for i in 0..5 {
        for version in 1..6 {
            let mut q = request(i);
            q.version = version;
            assert_eq!(q.encode().unwrap_err(), Error::Version);
            let mut r = response(i);
            r.version = version;
            assert_eq!(r.encode().unwrap_err(), Error::Version);
        }
    }
    let raw: Value = serde_json::from_slice(&request(0).encode().unwrap()).unwrap();
    for limit in [
        json!("32"),
        json!(-1),
        json!(4294967296u64),
        json!(null),
        json!(1.5),
    ] {
        let mut v = raw.clone();
        v["body"]["ProposalQuery"]["query"]["Page"]["limit"] = limit;
        assert!(Request::decode(&serde_json::to_vec(&v).unwrap()).is_err());
    }
    for key in ["cursor", "limit"] {
        let mut v = raw.clone();
        v["body"]["ProposalQuery"]["query"]["Page"]
            .as_object_mut()
            .unwrap()
            .remove(key);
        assert!(Request::decode(&serde_json::to_vec(&v).unwrap()).is_err());
    }
    let mut v = raw;
    v["body"]["ProposalQuery"]["owner"] = json!("lifetime");
    assert!(Request::decode(&serde_json::to_vec(&v).unwrap()).is_err());
    let mut q = request(0);
    if let RequestBody::ProposalQuery {
        query: ProposalQuery::Page { cursor, .. },
        ..
    } = &mut q.body
    {
        *cursor = Some("x".repeat(MAX_STRING_BYTES + 1));
    }
    assert!(q.encode().is_err());
}
#[test]
fn query_kind_detail_identity_and_every_request_field_remain_bound() {
    for (q, r) in [(0, 1), (1, 3), (3, 0), (4, 1)] {
        assert_eq!(
            Response::for_request(&request(q), response(r).body).unwrap_err(),
            Error::Correlation
        );
    }
    let mut wrong = response(3);
    if let ResponseBody::ProposalQuery(r) = &mut wrong.body {
        if let ProposalQueryResult::Detail { detail } = &mut **r {
            detail.motion.txid = "cd".repeat(32);
        }
    }
    assert_eq!(wrong.matches(&request(3)).unwrap_err(), Error::Correlation);
    for i in 0..5 {
        let q = request(i);
        let mut changed = q.clone();
        if let RequestBody::ProposalQuery { now, .. } = &mut changed.body {
            *now = Unsigned64::new(0);
        }
        assert_ne!(
            q.correlation_digest().unwrap(),
            changed.correlation_digest().unwrap()
        );
        assert_eq!(
            response(i).matches(&changed).unwrap_err(),
            Error::Correlation
        );
    }
}
