//! Exact postconditions for two-link removal and one orphan delivery slot.
use super::*;
impl Ledger {
    pub(super) fn notice_cleanup_rows(
        &self,
        scope: NoticeCleanupScope,
        tracked: &[RowKey],
    ) -> Result<Rows, LedgerError> {
        scope.validate().map_err(binding)?;
        if tracked.len() > scope.max_rows() {
            return Err(LedgerError::ContextMismatch);
        }
        let mut keys = tracked.iter().copied().collect::<BTreeSet<_>>();
        match scope {
            NoticeCleanupScope::Header { header } => {
                let mut query=self.store.connection.prepare("SELECT checkpoint FROM tally_notice_items WHERE header=?1 ORDER BY checkpoint LIMIT 3")?;
                let items = query
                    .query_map([header.as_slice()], |r| r.get::<_, Vec<u8>>(0))?;
                for item in items {
                    keys.insert(RowKey {
                        table: Table::NoticeItem,
                        id: id(item?)?,
                    });
                }
            }
            NoticeCleanupScope::Slot { slot, event } => {
                // Explicit absence of ALL references is a required readback
                // fact. A new/shared link makes even an absent event insufficient.
                let linked: bool = self
                    .store
                    .connection
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM tally_notice_items WHERE slot=?1)",
                        [slot.as_slice()],
                        |r| r.get(0),
                    )?;
                if linked {
                    return Err(LedgerError::ContextMismatch);
                }
                let held = self
                    .store
                    .connection
                    .query_row(
                        "SELECT event FROM tally_notice_events WHERE slot=?1",
                        [slot.as_slice()],
                        |r| r.get::<_, Vec<u8>>(0),
                    )
                    .optional()?;
                if held.map(id).transpose()?.is_some_and(|held| held != event) {
                    return Err(LedgerError::ContextMismatch);
                }
                for (table, id) in [
                    (Table::NoticeEvent, slot),
                    (Table::NoticeReferences, slot),
                    (Table::Outbox, event),
                    (Table::OutboxAttempts, event),
                ] {
                    keys.insert(RowKey { table, id });
                }
            }
        }
        let mut rows = Rows::new(Scope::NoticeCleanup(scope)).map_err(binding)?;
        for key in keys {
            let value = match key.table {
                Table::NoticeReferences => None,
                Table::OutboxAttempts => self.notice_attempt_value(key.id)?,
                _ => self.notice_projection_value(Scope::NoticeCleanup(scope), key)?,
            };
            rows.insert(key, value).map_err(binding)?;
        }
        Ok(rows)
    }
    pub(super) fn notice_attempt_value(
        &self,
        event: [u8; 32],
    ) -> Result<Option<Value>, LedgerError> {
        let mut query=self.store.connection.prepare("SELECT relay,length(CAST(state AS BLOB)),state,deadline,failures,length(CAST(reason AS BLOB)),reason FROM outbox_attempts WHERE event_id=?1 ORDER BY relay LIMIT 9")?;
        let rows = query
            .query_map([event.as_slice()], |r| {
                let state_len: usize = r.get(1)?;
                let reason_len: Option<usize> = r.get(5)?;
                if state_len > 12 || reason_len.is_some_and(|len| len > 13) {
                    return Err(rusqlite::Error::InvalidQuery);
                }
                Ok((
                    r.get::<_, u8>(0)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, u64>(3)?,
                    r.get::<_, u64>(4)?,
                    r.get::<_, Option<String>>(6)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        if rows.is_empty() {
            return Ok(None);
        }
        let values = rows
            .iter()
            .map(
                |(relay, state, deadline, failures, reason)| OutboxAttemptValue {
                    relay: *relay,
                    state,
                    deadline: *deadline,
                    failures: *failures,
                    reason: reason.as_deref(),
                },
            )
            .collect::<Vec<_>>();
        Value::outbox_attempts(&values).map(Some).map_err(binding)
    }
}
