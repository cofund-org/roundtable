//! Companion schema setup belongs to wallet opening, before the native runtime
//! is shared. Scanning and read workers never repair missing tables implicitly.
use super::*;

pub(crate) fn initialize(connection: &mut Connection) -> Result<(), BrowserError> {
    let transaction = connection.transaction().map_err(BrowserError::database)?;
    let written = (|| {
        electrum_sync::ensure_schema(&transaction)?;

        ensure_scan_coverage_table(&transaction)?;
        Ok(())
    })();
    match sql::finish(transaction, written) {
        sql::Outcome::Committed => Ok(()),
        sql::Outcome::Aborted(error) => Err(error),
        // The opening caller drops the connection on any error; no runtime
        // (and hence no retry or mutation authority) is published in this case.
        sql::Outcome::Unknown => Err(completion_unknown()),
    }
}
