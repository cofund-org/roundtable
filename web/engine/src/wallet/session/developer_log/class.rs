//! How a wallet or backend operation's record is classed: its category and level, and how an
//! operation that returned an error is said to have ended. Kept apart from the journal, which
//! is built only for a browser, so `tests/developer_log_class.rs` can take this file in by its
//! path.
use roundtable::app::diagnostic::{Category, Level};
use serde_json::Value;

pub(super) fn bitcoin_class(op: &str, status: &str) -> (Category, Level) {
    let category = if op.starts_with("formation.") {
        Category::RoundtableFormation
    } else if op.starts_with("musig2.") || op.starts_with("frost.") || op == "payment.approve" {
        Category::RoundtableSigning
    } else if op.starts_with("backend.")
        || op.starts_with("chain.")
        || op == "transaction.broadcast"
    {
        Category::BitcoinBackend
    } else {
        Category::BitcoinWallet
    };
    let level = if matches!(status, "failed" | "unknown" | "unavailable" | "refused") {
        Level::Warn
    } else if status == "canceled" {
        // Not a fault, and not as routine as a finished scan: it says why nothing changed.
        Level::Info
    } else if status == "started"
        || matches!(
            op,
            "wallet.scan"
                | "wallet.refresh"
                | "wallet.sync"
                | "wallet.recovery_scan"
                | "chain.refresh"
                | "session"
        )
    {
        Level::Debug
    } else {
        Level::Info
    };
    (category, level)
}

/// How an operation that returned an error ended, with its record's summary, read from the
/// closed fields its error left (`bitcoin_failure_fields`).
///
/// A wallet scan or refresh stopped because a newer one took its place, or because its table or
/// network was let go, did not fail: nothing went wrong and nothing is owed. It is `canceled`,
/// so `failed` is left for a scan that could not finish.
pub fn unfinished(operation: &str, fields: &Value) -> (&'static str, &'static str) {
    if operation == "chain.refresh" && fields["execution_boundary"] == "wallet_scan_acquisition" {
        ("deferred", "Chain refresh is waiting for the wallet scan")
    } else if matches!(operation, "wallet.scan" | "wallet.refresh")
        && fields["execution_status"] == "Canceled"
    {
        (
            "canceled",
            "Wallet operation was stopped before it finished",
        )
    } else {
        ("failed", "Bitcoin wallet operation did not complete")
    }
}
