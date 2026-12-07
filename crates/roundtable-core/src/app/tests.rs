use super::*;

#[derive(Deserialize)]
struct Vector {
    encoded: String,
    unreviewed_sha256: String,
    reviewed_sha256: String,
}

#[test]
fn existing_command_bytes_and_review_bound_digests_are_stable() {
    let vectors: Vec<Vector> = serde_json::from_str(include_str!("commands-v1.json")).unwrap();
    assert_eq!(vectors.len(), 9);
    for v in vectors {
        let command: Command = serde_json::from_str(&v.encoded).unwrap();
        let bytes = serde_json::to_vec(&command).unwrap();
        assert_eq!(bytes, v.encoded.as_bytes());
        assert_eq!(
            request_digest(&bytes, None).unwrap(),
            hex(&v.unreviewed_sha256)
        );
        assert_eq!(
            request_digest(&bytes, Some([7; 32])).unwrap(),
            hex(&v.reviewed_sha256)
        );
    }
}
fn hex(value: &str) -> [u8; 32] {
    let bytes: Vec<u8> = (0..64)
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).unwrap())
        .collect();
    bytes.try_into().unwrap()
}

#[test]
fn outcome_encoding_preserves_independent_facts_without_granting_replay() {
    let vectors: Vec<String> = serde_json::from_str(include_str!("outcomes-v2.json")).unwrap();
    assert_eq!(vectors.len(), 9);
    for encoded in vectors {
        let value: CommandOutcome = serde_json::from_str(&encoded).unwrap();
        assert_eq!(serde_json::to_string(&value).unwrap(), encoded);
        let mut object: serde_json::Value = serde_json::from_str(&encoded).unwrap();
        object.as_object_mut().unwrap().remove("invocation");
        assert!(serde_json::from_value::<CommandOutcome>(object).is_err());
        let mut object: serde_json::Value = serde_json::from_str(&encoded).unwrap();
        object["additional"] = true.into();
        assert!(serde_json::from_value::<CommandOutcome>(object).is_err());
    }
    // A trait default is conservative. It does not make a missing serialized field valid.
    assert_eq!(
        CommandInvocation::default(),
        CommandInvocation::MayHaveStarted
    );
}

#[test]
fn opaque_id_and_encoding_bounds_preserve_the_native_admission_contract() {
    for valid in ["x".into(), "a".repeat(128), "opaque\0\nID".into()] {
        assert!(valid_operation_id(&valid));
    }
    for invalid in [String::new(), "a".repeat(129), "東京".into()] {
        assert!(!valid_operation_id(&invalid));
    }
    assert!(request_digest(&vec![0; MAX_COMMAND_BYTES], None).is_some());
    assert!(request_digest(&vec![0; MAX_COMMAND_BYTES + 1], None).is_none());
    let encoded = b"\"Decline\"";
    assert_ne!(
        request_digest(encoded, None),
        request_digest(encoded, Some([0; 32]))
    );
    assert_ne!(
        request_digest(encoded, Some([0; 32])),
        request_digest(encoded, Some([1; 32]))
    );
    assert_ne!(
        request_digest(encoded, None),
        request_digest(b"\"Decline\" ", None)
    );
}
