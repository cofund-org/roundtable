//! Fixed nonce-offer outbox membership; allocation is owned by nonce windows.
use super::*;
use rusqlite::params;
type Stream = [u8; 16];
/// Whether this member may still offer nonces from its own window: present
/// in the journal, not retired and not used up.
fn window_usable(index: &crate::store::proposal_journal::JournalIndex, stream: &Stream) -> bool {
    index
        .nonce_windows
        .windows
        .get(stream)
        .is_some_and(|window| {
            window.retired.is_none() && window.used() != window.descriptor.full_mask()
        })
}
impl Ledger {
    pub(super) fn insert_supply_wrap(
        tx: &rusqlite::Transaction<'_>,
        row: &OutboxRow<'_>,
        allocation: Stream,
    ) -> Result<(), LedgerError> {
        let inserted = tx.execute(
            "INSERT INTO outbox(event_id,nonce_allocation,event_json,relay_list_hash,size_class,created_at)
             VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT(event_id) DO NOTHING",
            params![row.event_id.as_slice(),allocation.as_slice(),row.event_json,row.relay_list_hash.as_slice(),
                    row.size_class,i64::try_from(row.created_at).map_err(|_| LedgerError::ContextMismatch)?],
        )?;
        if inserted == 0 {
            let matches: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM outbox WHERE event_id=?1 AND nonce_allocation=?2
                 AND event_json=?3 AND relay_list_hash=?4 AND size_class=?5)",
                params![
                    row.event_id.as_slice(),
                    allocation.as_slice(),
                    row.event_json,
                    row.relay_list_hash.as_slice(),
                    row.size_class
                ],
                |r| r.get(0),
            )?;
            if !matches {
                return Err(LedgerError::ContextMismatch);
            }
        }
        Ok(())
    }

    pub(crate) fn enqueue_nonce_window(
        &mut self,
        row: OutboxRow<'_>,
        stream: Stream,
    ) -> Result<(), LedgerError> {
        self.check_durable()?;
        self.transaction(|tx| Self::insert_supply_wrap(tx, &row, stream))
    }

    fn queued_nonce_allocation(&self, event: &[u8; 32]) -> Result<Option<Stream>, LedgerError> {
        self.ensure_usable()?;
        self.store.connection.query_row(
            "SELECT nonce_allocation FROM outbox WHERE event_id=?1 AND nonce_allocation IS NOT NULL",
            [event.as_slice()], |row| row.get(0),
        ).optional().map_err(Into::into)
    }

    pub(crate) fn own_nonce_window_usable(
        &self,
        event: &[u8; 32],
    ) -> Result<Option<bool>, LedgerError> {
        let Some(stream) = self.queued_nonce_allocation(event)? else {
            return Ok(None);
        };
        self.with_journal_index(|i| Ok(Some(window_usable(i, &stream))))
    }
    /// Outbox rows of own nonce windows that can no longer be used: retired,
    /// used up, or gone from the journal. Reads IDs and windows only, and the
    /// journal index once.
    pub(crate) fn unusable_nonce_window_rows(&self) -> Result<Vec<[u8; 32]>, LedgerError> {
        self.ensure_usable()?;
        let rows = {
            let mut query = self.store.connection.prepare(
                "SELECT event_id,nonce_allocation FROM outbox WHERE nonce_allocation IS NOT NULL",
            )?;
            let rows = query.query_map([], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
            })?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        if rows.is_empty() {
            return Ok(Vec::new());
        }
        self.with_journal_index(|i| {
            let mut unusable = Vec::new();
            for (event, stream) in rows {
                let stream =
                    Stream::try_from(stream).map_err(|_| LedgerError::ContextMismatch)?;
                if !window_usable(i, &stream) {
                    unusable.push(event.try_into().map_err(|_| LedgerError::Io)?);
                }
            }
            Ok(unusable)
        })
    }
    pub(crate) fn fixed_offer_window(
        &self,
        event: &[u8; 32],
    ) -> Result<Option<Stream>, LedgerError> {
        let Some(window) = self.queued_nonce_allocation(event)? else {
            return Ok(None);
        };
        self.with_journal_index(|i| {
            Ok(i.nonce_windows
                .windows
                .contains_key(&window)
                .then_some(window))
        })
    }
    /// Every owed offer row, bytes included. The relay loop reads only due
    /// rows (`due_unpaid_outbox`); tests read them all.
    #[cfg(test)]
    pub(crate) fn owed_nonce_windows(&self) -> Result<Vec<OwedWrap>, LedgerError> {
        self.owed_matching("o.nonce_allocation IS NOT NULL")
    }
    pub(crate) fn retire_nonce_window(&self, event: &[u8; 32]) -> Result<(), LedgerError> {
        self.transaction(|tx| {
            tx.execute("DELETE FROM outbox WHERE event_id=?1", [event.as_slice()])?;
            Ok(())
        })
    }
}
