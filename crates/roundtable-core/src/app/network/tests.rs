use super::*;

#[test]
fn wallet_scan_scope_remains_distinct_from_chain_refresh_and_admission() {
    let covered = WalletOperation::Refresh.scan_request().unwrap();
    let explicit = WalletOperation::Sync.scan_request().unwrap();
    assert_eq!(covered.stop_gap, 20);
    assert_eq!(explicit.stop_gap, covered.stop_gap);
    assert_eq!(covered.mode, ScanMode::Covered);
    assert_eq!(explicit.mode, ScanMode::ExplicitRecovery);
    for stop_gap in [0, 20, 1_000, 10_000, u32::MAX] {
        let request = WalletOperation::Recovery { stop_gap };
        let scan = request.scan_request().unwrap();
        assert_eq!(scan.mode, ScanMode::ExplicitRecovery);
        assert_eq!(scan.stop_gap, stop_gap);
    }
    for current_time_seconds in [0, 9_007_199_254_740_993, u64::MAX] {
        assert!(WalletOperation::Chain {
            current_time_seconds
        }
        .scan_request()
        .is_none());
    }
}

#[test]
fn recovery_depths_are_closed_and_do_not_expand_through_type_conversion() {
    for stop_gap in [20, 1_000, 10_000] {
        assert!(WalletOperation::Recovery { stop_gap }.valid_scan_depth());
    }
    for stop_gap in [0, 19, 21, 999, 1_001, 9_999, 10_001, u32::MAX] {
        assert!(!WalletOperation::Recovery { stop_gap }.valid_scan_depth());
    }
    for operation in [
        WalletOperation::Refresh,
        WalletOperation::Sync,
        WalletOperation::Chain {
            current_time_seconds: u64::MAX,
        },
    ] {
        assert!(operation.valid_scan_depth());
    }
}

#[test]
fn relay_work_budget_keeps_zero_and_caps_oversized_requests_without_wrapping() {
    assert_eq!(RelayOperation::Drive.work_budget_ms(), 10_000);
    assert_eq!(RelayOperation::ContinueSigning.work_budget_ms(), 10_000);
    assert_eq!(RelayOperation::ContinuePublicInbox.work_budget_ms(), 10_000);
    for (requested, expected) in [
        (0, 0),
        (1, 1),
        (9_999, 9_999),
        (10_000, 10_000),
        (11_999, 11_999),
        (12_000, 12_000),
        (12_001, 12_000),
        (u64::MAX, 12_000),
    ] {
        for electrum_endpoint in [None, Some("wss://example.invalid/electrum".into())] {
            let operation = RelayOperation::Deliver {
                budget_ms: requested,
                electrum_endpoint,
            };
            assert_eq!(operation.work_budget_ms(), expected);
        }
    }
}
