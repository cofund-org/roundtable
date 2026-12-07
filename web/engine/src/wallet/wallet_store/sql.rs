//! Actual SQLite completion evidence. A failed COMMIT followed by a failed
//! ROLLBACK is unknown, even if the connection is now in autocommit mode.
use super::*;

pub(super) enum Outcome {
    Committed,
    Aborted(BrowserError),
    Unknown,
}
pub(super) fn finish(
    mut transaction: crate::wallet::db::Transaction<'_>,
    written: Result<(), BrowserError>,
) -> Outcome {
    if let Err(error) = written {
        return match transaction.rollback() {
            Ok(()) => Outcome::Aborted(error),
            Err(_) => Outcome::Unknown,
        };
    }
    // The consuming commit method's destructor cannot supply rollback evidence.
    transaction.set_drop_behavior(crate::wallet::db::DropBehavior::Ignore);
    if let Err(error) = transaction.execute_batch("COMMIT") {
        return match transaction.execute_batch("ROLLBACK") {
            Ok(()) => Outcome::Aborted(BrowserError::database(error)),
            Err(_) => Outcome::Unknown,
        };
    }
    Outcome::Committed
}
