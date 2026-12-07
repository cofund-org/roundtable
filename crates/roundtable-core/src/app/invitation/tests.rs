use super::*;
use serde_json::{json, Value};

fn check() -> InvitationCheckMetadata {
    InvitationCheckMetadata {
        episode_id: Some(u64::MAX),
        requested_at_seconds: Some((1_u64 << 53) + 1),
        remaining_millis: u64::MAX - 1,
        last_completed_at_seconds: None,
        reason: InvitationCheckReason::HistoryPending,
    }
}
fn notification() -> NotificationRecord {
    NotificationRecord {
        decision_id: "decision".into(),
        table_fingerprint: "table".into(),
        table_name: "A λ table".into(),
        threshold: 2,
        participant_count: 3,
        initial_member_name: None,
        network: ReferenceNetwork::Mutinynet,
        local_decision: InvitationDecision::Rejected,
        cancellation_id: "cancellation".into(),
        canceled_seat: 2,
        relay_count: 3,
        acknowledged_mask: 5,
        acknowledged_relay_count: 2,
        pending: true,
        runnable: false,
        retry_at: Some(u64::MAX),
        generation: (1_u64 << 53) + 3,
        event_id: None,
        delivery: None,
        service_eligible: false,
        service_deadline_unix: Some(u64::MAX - 1),
        relay_active: false,
        next_wake_unix: Some(u64::MAX - 2),
        retry_available: true,
    }
}

#[test]
fn check_metadata_preserves_exact_decimal_u64_and_explicit_absence() {
    let original = check();
    let value = serde_json::to_value(&original).unwrap();
    assert_eq!(value["episode_id"], u64::MAX.to_string());
    assert_eq!(value["requested_at_seconds"], "9007199254740993");
    assert_eq!(value["remaining_millis"], (u64::MAX - 1).to_string());
    assert_eq!(value["last_completed_at_seconds"], Value::Null);
    assert_eq!(
        serde_json::from_value::<InvitationCheckMetadata>(value).unwrap(),
        original
    );
}

#[test]
fn incomplete_or_authority_bearing_metadata_is_refused() {
    let valid = serde_json::to_value(check()).unwrap();
    for field in [
        "episode_id",
        "requested_at_seconds",
        "remaining_millis",
        "last_completed_at_seconds",
        "reason",
    ] {
        let mut changed = valid.clone();
        changed.as_object_mut().unwrap().remove(field);
        assert!(
            serde_json::from_value::<InvitationCheckMetadata>(changed).is_err(),
            "{field}"
        );
    }
    for field in ["owner", "review", "invocation", "native_handle"] {
        let mut changed = valid.clone();
        changed[field] = json!("copied-label");
        assert!(
            serde_json::from_value::<InvitationCheckMetadata>(changed).is_err(),
            "{field}"
        );
    }
    for bad in [
        json!(1),
        json!(1.0),
        json!("01"),
        json!("-1"),
        json!("18446744073709551616"),
    ] {
        let mut changed = valid.clone();
        changed["remaining_millis"] = bad;
        assert!(serde_json::from_value::<InvitationCheckMetadata>(changed).is_err());
    }
}

#[test]
fn notification_facts_keep_masks_pending_runnable_and_delivery_distinct() {
    let record = notification();
    let original = NotificationSnapshot {
        pending_count: 1,
        runnable: false,
        retry_at: None,
        records: vec![record],
        retained_recovery_execution: Some(Execution {
            relay_active: true,
            service_eligible: false,
            service_deadline_unix: Some(u64::MAX),
            next_wake_unix: None,
            retry_available: false,
        }),
    };
    let encoded = serde_json::to_value(&original).unwrap();
    assert_eq!(encoded["records"][0]["generation"], "9007199254740995");
    assert_eq!(encoded["records"][0]["retry_at"], u64::MAX.to_string());
    assert_eq!(encoded["records"][0]["acknowledged_mask"], 5);
    assert_eq!(encoded["records"][0]["pending"], true);
    assert_eq!(encoded["records"][0]["runnable"], false);
    assert_eq!(encoded["records"][0]["delivery"], Value::Null);
    assert_eq!(
        serde_json::from_value::<NotificationSnapshot>(encoded.clone()).unwrap(),
        original
    );
    for field in ["retry_at", "retained_recovery_execution"] {
        let mut changed = encoded.clone();
        changed.as_object_mut().unwrap().remove(field);
        assert!(serde_json::from_value::<NotificationSnapshot>(changed).is_err());
    }
    let mut changed = encoded;
    changed["records"][0]
        .as_object_mut()
        .unwrap()
        .remove("event_id");
    assert!(serde_json::from_value::<NotificationSnapshot>(changed).is_err());
}

#[test]
fn reference_chains_remain_distinct_and_do_not_expand_native_support() {
    for (value, name) in [
        (ReferenceNetwork::Regtest, "Regtest"),
        (ReferenceNetwork::Signet, "Signet"),
        (ReferenceNetwork::Mutinynet, "Mutinynet"),
    ] {
        assert_eq!(serde_json::to_value(value).unwrap(), name);
        assert_eq!(
            serde_json::from_value::<ReferenceNetwork>(json!(name)).unwrap(),
            value
        );
    }
    assert_ne!(ReferenceNetwork::Signet, ReferenceNetwork::Mutinynet);
    for name in ["Bitcoin", "Testnet", "Testnet4", "signet", "mutinynet"] {
        assert!(serde_json::from_value::<ReferenceNetwork>(json!(name)).is_err());
    }
}

#[test]
fn ownership_completion_remains_a_detached_observation() {
    let value = InvitationOwnershipResult::Retired {
        receipt: RetirementReceipt {
            retirement_id: "original-retirement".into(),
            table_fingerprint: "original-table".into(),
            notification_retained: false,
        },
    };
    let mut encoded = serde_json::to_value(&value).unwrap();
    assert_eq!(
        serde_json::from_value::<InvitationOwnershipResult>(encoded.clone()).unwrap(),
        value
    );
    assert_eq!(
        serde_json::to_value(InvitationOwnershipResult::Complete).unwrap(),
        "Complete"
    );
    encoded["Retired"]["receipt"]["permission"] = json!(true);
    assert!(serde_json::from_value::<InvitationOwnershipResult>(encoded).is_err());
}
