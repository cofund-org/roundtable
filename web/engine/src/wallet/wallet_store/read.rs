//! Native reads share the original connection, but cannot perform SQL writes.
//! BDK's load calls its initializer: existing schema checks are harmless, while
//! a missing schema or migration must fail here and be handled at wallet open.
use super::*;

/// Only used by callers inside the native read barrier. Cleanup or an unresolved
/// commit takes precedence over this retryable result.
pub(crate) fn read_error(error: crate::wallet::db::Error) -> BrowserError {
    if error
        .sqlite_error()
        .is_some_and(|code| code.extended_code == crate::wallet::db::ffi::SQLITE_IOERR_READ)
    {
        BrowserError::Execution {
            status: BrowserExecutionStatus::Deferred,
            details: "wallet_storage_read_retry".into(),
        }
    } else {
        BrowserError::database(error)
    }
}

fn query_only(connection: &rusqlite::Connection) -> Result<bool, BrowserError> {
    connection
        .pragma_query_value(None, "query_only", |row| row.get(0))
        .map_err(BrowserError::database)
}

/// Trusted native callback; it must not change connection configuration. This
/// is a write barrier for reads, not a sandbox for arbitrary SQL. The runtime
/// mutex excludes other native users throughout setup, the read and cleanup.
/// Nested candidate loads preserve the outer read-only setting. No new SQLite
/// owner, wallet type, snapshot authority or mutation receipt is introduced.
pub(crate) fn read_only<T>(
    runtime: &mut WalletRuntime,
    effect: impl FnOnce(&mut WalletRuntime) -> Result<T, BrowserError>,
) -> Result<T, BrowserError> {
    ensure_resolved(runtime)?;
    if !runtime.connection.is_autocommit() {
        return quarantine(runtime);
    }
    let already_read_only = query_only(&runtime.connection)?;
    if !already_read_only
        && (runtime
            .connection
            .pragma_update(None, "query_only", true)
            .is_err()
            || !matches!(query_only(&runtime.connection), Ok(true)))
    {
        return quarantine(runtime);
    }
    let result = effect(runtime);
    // A failed read must not leave a transaction or altered connection mode
    // available to a subsequent write. Refuse that runtime until it is closed.
    if !runtime.connection.is_autocommit() || !matches!(query_only(&runtime.connection), Ok(true)) {
        return quarantine(runtime);
    }
    if !already_read_only
        && (runtime
            .connection
            .pragma_update(None, "query_only", false)
            .is_err()
            || !matches!(query_only(&runtime.connection), Ok(false)))
    {
        return quarantine(runtime);
    }
    ensure_resolved(runtime)?;
    result
}

fn quarantine<T>(runtime: &mut WalletRuntime) -> Result<T, BrowserError> {
    runtime.store_uncertain = true;
    Err(completion_unknown())
}
