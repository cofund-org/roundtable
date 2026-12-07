#![cfg(feature = "experimental-tally")]
use roundtable_core::{
    motion::sign_protocol::Plan,
    store::{
        nonce_domain, nonce_windows, tally_checkpoints, tally_policies, tally_private, tally_supply,
    },
};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::Value;

fn check_json<T: DeserializeOwned + Serialize>(raw: &str) {
    let value: T = serde_json::from_str(raw).unwrap();
    assert_eq!(serde_json::to_string(&value).unwrap(), raw);
}

#[test]
fn protected_values_match_the_pre_extraction_native_bytes_and_fields() {
    let corpus: Value =
        serde_json::from_str(include_str!("fixtures/protected-values.json")).unwrap();
    assert_eq!(
        corpus["source_commit"],
        "26d77036815a9307dd943f1817a365ef4191efcc"
    );
    for row in corpus["snapshots"].as_array().unwrap() {
        let raw = row["json"].as_str().unwrap();
        match row["kind"].as_str().unwrap() {
            "nonce_windows" => check_json::<nonce_windows::Index>(raw),
            "nonce_domain" => check_json::<nonce_domain::Index>(raw),
            "supply" => check_json::<tally_supply::Index>(raw),
            "checkpoints" => check_json::<tally_checkpoints::Index>(raw),
            "policies" => assert!(
                serde_json::from_str::<tally_policies::Index>(raw).is_err(),
                "the frozen sample contains a pending policy replacement"
            ),
            "plan" => check_json::<Plan>(raw),
            "private" => check_json::<tally_private::State>(raw),
            other => panic!("unknown corpus type {other}"),
        }
    }
    for row in corpus["records"].as_array().unwrap() {
        let bytes: Vec<u8> = serde_json::from_value(row["bytes"].clone()).unwrap();
        let (encoded, debug) = match row["kind"].as_str().unwrap() {
            "supply" => {
                let v = tally_supply::Record::decode(&bytes).unwrap();
                (v.encode().unwrap(), format!("{v:?}"))
            }
            "checkpoint" => {
                let v = tally_checkpoints::Record::decode(&bytes).unwrap();
                (v.encode().unwrap(), format!("{v:?}"))
            }
            // These archived tags are exercised by the coordinator journal rejection test.
            "policy" => {
                assert_eq!(bytes.first(), Some(&34));
                continue;
            }
            "private" => {
                let v = tally_private::Record::decode(&bytes).unwrap();
                (v.encode().unwrap(), format!("{v:?}"))
            }
            other => panic!("unknown corpus type {other}"),
        };
        assert_eq!(encoded, bytes, "{}", row["label"]);
        assert_eq!(debug, row["debug"].as_str().unwrap(), "{}", row["label"]);
    }
}
