/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
//! How the developer log classes a wallet operation's record. The library itself is built only
//! for a browser, so the rules' file is taken in here by its path.
#[path = "../src/wallet/session/developer_log/class.rs"]
#[allow(dead_code)]
mod class;

use class::{bitcoin_class, unfinished};
use roundtable::app::diagnostic::{Category, Level};
use serde_json::json;

/// What `bitcoin_failure_fields` leaves for a scan a newer one took the place of.
fn canceled() -> serde_json::Value {
    json!({"error_category": "execution", "execution_status": "Canceled", "elapsed_ms": 64})
}

#[test]
fn a_scan_stopped_for_a_newer_one_is_not_a_failure() {
    for operation in ["wallet.scan", "wallet.refresh"] {
        let (status, summary) = unfinished(operation, &canceled());
        assert_eq!(status, "canceled", "{operation}");
        assert!(!summary.contains("fail") && !summary.contains("did not complete"));
        // Kept at a level an export of "info and above" still shows, below the warnings.
        assert_eq!(
            bitcoin_class(operation, status),
            (Category::BitcoinWallet, Level::Info)
        );
    }
}

#[test]
fn a_scan_that_could_not_finish_is_still_a_warning() {
    let failures = [
        json!({"error_category": "electrum", "failure_kind": "timeout"}),
        json!({"error_category": "execution", "execution_status": "Deadline"}),
        json!({"error_category": "execution", "execution_status": "Deferred",
            "execution_boundary": "scan_owner_superseded"}),
        json!({"error_category": "database"}),
    ];
    for operation in ["wallet.scan", "wallet.refresh"] {
        for fields in &failures {
            let (status, _) = unfinished(operation, fields);
            assert_eq!(status, "failed", "{operation} {fields}");
            assert_eq!(bitcoin_class(operation, status).1, Level::Warn);
        }
    }
}

#[test]
fn only_a_wallet_scan_or_refresh_is_let_off_as_canceled() {
    // A person's command that was stopped is still something they need to see.
    for operation in [
        "payment.prepare",
        "payment.approve",
        "command.execute",
        "transaction.broadcast",
    ] {
        let (status, _) = unfinished(operation, &canceled());
        assert_eq!(status, "failed", "{operation}");
        assert_eq!(bitcoin_class(operation, status).1, Level::Warn);
    }
}

#[test]
fn a_chain_refresh_waiting_for_the_scan_is_still_deferred() {
    let waiting = json!({"error_category": "execution", "execution_status": "Deferred",
        "execution_boundary": "wallet_scan_acquisition"});
    assert_eq!(unfinished("chain.refresh", &waiting).0, "deferred");
    assert_eq!(
        bitcoin_class("chain.refresh", "deferred"),
        (Category::BitcoinBackend, Level::Debug)
    );
    assert_eq!(unfinished("wallet.scan", &waiting).0, "failed");
}

#[test]
fn finished_and_started_scans_keep_their_levels() {
    assert_eq!(bitcoin_class("wallet.scan", "completed").1, Level::Debug);
    assert_eq!(bitcoin_class("wallet.scan", "started").1, Level::Debug);
    assert_eq!(
        bitcoin_class("payment.prepare", "completed"),
        (Category::BitcoinWallet, Level::Info)
    );
    assert_eq!(
        bitcoin_class("formation.approve", "completed").0,
        Category::RoundtableFormation
    );
    assert_eq!(
        bitcoin_class("payment.approve", "failed"),
        (Category::RoundtableSigning, Level::Warn)
    );
}
