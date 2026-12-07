//! Bounded native readback of one notice's two slots and exact outbox rows.
use super::*;
use rusqlite::params;
impl Ledger {
    pub(super) fn notice_projection_value(
        &self,
        scope: Scope,
        key: RowKey,
    ) -> Result<Option<Value>, LedgerError> {
        let header = match scope {
            Scope::Notice(scope) => Some(scope.header),
            Scope::Proposer(_) => None,
            Scope::NoticeCleanup(NoticeCleanupScope::Header { header }) => Some(header),
            Scope::NoticeCleanup(NoticeCleanupScope::Slot { .. }) => None,
            _ => return Err(LedgerError::ContextMismatch),
        };
        let db = &self.store.connection;
        match key.table {
            Table::NoticeItem => {
                let header = header.ok_or(LedgerError::ContextMismatch)?;
                let row = db
                    .query_row(
                        "SELECT slot FROM tally_notice_items WHERE header=?1 AND checkpoint=?2",
                        params![header.as_slice(), key.id.as_slice()],
                        |r| r.get::<_, Vec<u8>>(0),
                    )
                    .optional()?;
                row.map(|slot| Ok(Value::notice_item(header, id(slot)?)))
                    .transpose()
            }
            Table::NoticeEvent => {
                let row = db.query_row("SELECT checkpoint,event,length(body),body,relay_hash,accepted FROM tally_notice_events WHERE slot=?1", [key.id.as_slice()], |r| {
                    let len: usize = r.get(2)?;
                    if len == 0 || len > crate::socket::event::MAX_EVENT_BYTES { return Err(rusqlite::Error::InvalidQuery); }
                    Ok((r.get::<_,Vec<u8>>(0)?,r.get::<_,Vec<u8>>(1)?,r.get::<_,Vec<u8>>(3)?,r.get::<_,Vec<u8>>(4)?,r.get::<_,bool>(5)?))
                }).optional()?;
                row.map(|(checkpoint, event, body, routes, accepted)| {
                    Value::notice_event(id(checkpoint)?, id(event)?, &body, id(routes)?, accepted)
                        .map_err(binding)
                })
                .transpose()
            }
            Table::Outbox => {
                let row = db.query_row("SELECT txid,length(event_json),event_json,relay_list_hash,relay_ok_mask,size_class,created_at,remints FROM outbox WHERE event_id=?1",[key.id.as_slice()],|r| {
                    let len: usize = r.get(1)?;
                    if len == 0 || len > crate::socket::event::MAX_EVENT_BYTES { return Err(rusqlite::Error::InvalidQuery); }
                    Ok((r.get::<_,Option<Vec<u8>>>(0)?,r.get::<_,Vec<u8>>(2)?,r.get::<_,Vec<u8>>(3)?,r.get::<_,u64>(4)?,r.get::<_,u64>(5)?,r.get::<_,u64>(6)?,r.get::<_,u64>(7)?))
                }).optional()?;
                row.map(
                    |(txid, body, routes, relay_ok_mask, size_class, created_at, remints)| {
                        Value::outbox(OutboxValue {
                            txid: txid.map(id).transpose()?,
                            body: &body,
                            routes: id(routes)?,
                            relay_ok_mask,
                            size_class,
                            created_at,
                            remints,
                        })
                        .map_err(binding)
                    },
                )
                .transpose()
            }
            _ => Err(LedgerError::ContextMismatch),
        }
    }
    pub(super) fn notice_projection_rows(
        &self,
        scope: NoticeScope,
        tracked: &[RowKey],
    ) -> Result<Rows, LedgerError> {
        scope.validate().map_err(binding)?;
        if tracked.len() > 6 {
            return Err(LedgerError::ContextMismatch);
        }
        // Include the whole header link set, not merely the two expected links.
        // A third or foreign checkpoint is corruption, never a short clean page.
        let mut q = self
            .store
            .connection
            .prepare("SELECT checkpoint FROM tally_notice_items WHERE header=?1 LIMIT 3")?;
        let current = q
            .query_map([scope.header.as_slice()], |r| r.get::<_, Vec<u8>>(0))?;
        for value in current {
            if !scope
                .proofs()
                .contains(&id(value?)?)
            {
                return Err(LedgerError::ContextMismatch);
            }
        }
        let mut keys = tracked.iter().copied().collect::<BTreeSet<_>>();
        for (checkpoint, slot) in scope.proofs().into_iter().zip(scope.slots()) {
            keys.insert(RowKey {
                table: Table::NoticeItem,
                id: checkpoint,
            });
            keys.insert(RowKey {
                table: Table::NoticeEvent,
                id: slot,
            });
            let event = self
                .store
                .connection
                .query_row(
                    "SELECT event FROM tally_notice_events WHERE slot=?1",
                    [slot.as_slice()],
                    |r| r.get::<_, Vec<u8>>(0),
                )
                .optional()?;
            if let Some(event) = event {
                keys.insert(RowKey {
                    table: Table::Outbox,
                    id: id(event)?,
                });
            }
        }
        let mut rows = Rows::new(Scope::Notice(scope)).map_err(binding)?;
        for key in keys {
            rows.insert(
                key,
                self.notice_projection_value(Scope::Notice(scope), key)?,
            )
            .map_err(binding)?;
        }
        Ok(rows)
    }
}
