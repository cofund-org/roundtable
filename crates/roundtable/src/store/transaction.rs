//! Native transaction observations. A generic error is not rollback evidence.
use super::{Ledger, LedgerError};

pub(super) enum Transaction<T> {
    Committed(T),
    /// The mutation closure was never invoked.
    NotInvoked(LedgerError),
    /// SQLite positively acknowledged the explicit rollback.
    Aborted(LedgerError),
    /// Commit or rollback failed. The original Ledger is poisoned.
    Indeterminate(LedgerError),
}
impl<T> Transaction<T> {
    pub(super) fn into_result(self) -> Result<T, LedgerError> {
        match self {
            Self::Committed(value) => Ok(value),
            Self::NotInvoked(error) | Self::Aborted(error) | Self::Indeterminate(error) => {
                Err(error)
            }
        }
    }
}

impl Ledger {
    #[track_caller]
    pub(super) fn transaction<T>(
        &self,
        apply: impl FnOnce(&rusqlite::Transaction<'_>) -> Result<T, LedgerError>,
    ) -> Result<T, LedgerError> {
        self.transaction_report(apply).into_result()
    }

    /// Same native transaction and barrier boundary as every existing caller.
    /// Classification is observed here, never inferred from the returned error.
    #[track_caller]
    pub(super) fn transaction_report<T>(
        &self,
        apply: impl FnOnce(&rusqlite::Transaction<'_>) -> Result<T, LedgerError>,
    ) -> Transaction<T> {
        if let Err(error) = self.check_durable() {
            return Transaction::NotInvoked(error);
        }
        let tx = match self.store.connection.unchecked_transaction() {
            Ok(tx) => tx,
            Err(_) => return Transaction::NotInvoked(LedgerError::Io),
        };
        match apply(&tx) {
            Ok(value) => match self.commit(tx) {
                Ok(()) => Transaction::Committed(value),
                Err(error) => Transaction::Indeterminate(error),
            },
            Err(error) => {
                if tx.rollback().is_err() {
                    self.poisoned.set(true);
                    Transaction::Indeterminate(LedgerError::ReopenRequired)
                } else {
                    Transaction::Aborted(error)
                }
            }
        }
    }
}
