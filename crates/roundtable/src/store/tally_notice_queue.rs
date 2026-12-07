//! One bounded ordinary-table notice projection, prepared on its original Ledger.
//! Existing slots keep their original wrap. Global pruning is a separate effect.
use super::*;
use crate::motion::tally_codec::tagged;
use crate::store::orderings::{
    projection_task, protocol_read,
    tally_projection_store::{
        Mutation, NoticeScope, OutboxValue, Plan, Prepared, RowKey, Scope, Table, Value,
    },
    ProjectionFlight, ProjectionReadback, ProjectionReport, ProjectionTask,
};
use roundtable_core::{
    runtime::{identity::ProjectionKey, time::Deadline},
    store::tally_evidence::Intake,
};

struct Wrap {
    checkpoint: Id,
    slot: Id,
    event: Id,
    body: Vec<u8>,
    accepted: bool,
    new_event: bool,
    new_outbox: bool,
    created_at: u64,
}
struct Change {
    scope: NoticeScope,
    wraps: Vec<Wrap>,
}

/// Owns the exact row plan and opening/revision. It is not an invocation permit.
pub struct NoticeQueueWrite(protocol_read::Read<Prepared<Change>>);
impl NoticeQueueWrite {
    /// Validate the original opening/revision and return its exact row plan.
    /// This reads native storage and belongs on the owning worker.
    pub fn plan(&self, ledger: &Ledger) -> Result<Plan, LedgerError> {
        Ok(self.0.current(ledger)?.plan)
    }
    /// Retain exact readback independently before invocation. The host must
    /// separately reserve its worker and admit the original live operation.
    pub fn bind(
        self,
        ledger: &Ledger,
        key: ProjectionKey,
        deadline: Deadline,
    ) -> Result<(ProjectionTask, ProjectionFlight), LedgerError> {
        let readback =
            ProjectionReadback::prepared(self.0.current(ledger)?, ledger.history_identity(), key)?;
        Ok(projection_task::bind(
            projection_task::Write::Notice(self),
            readback,
            deadline,
        ))
    }
    pub(in crate::store::orderings) fn outgoing(
        &self,
        ledger: &Ledger,
    ) -> Result<Vec<(Id, Vec<u8>)>, LedgerError> {
        Ok(self
            .0
            .current(ledger)?
            .change
            .wraps
            .iter()
            .filter(|w| w.new_outbox)
            .map(|w| (w.event, w.body.clone()))
            .collect())
    }
}
fn binding(_: crate::motion::tally_codec::Error) -> LedgerError {
    LedgerError::ContextMismatch
}
fn id(bytes: Vec<u8>) -> Result<Id, LedgerError> {
    bytes.try_into().map_err(|_| LedgerError::ContextMismatch)
}
fn row(table: Table, id: Id) -> RowKey {
    RowKey { table, id }
}
impl Ledger {
    pub(crate) fn prepare_tally_notice_queue(
        &self,
        header: Id,
        rows: &[OutboxRow<'_>],
    ) -> Result<NoticeQueueWrite, LedgerError> {
        // Before cloning bodies or reading any caller-selected SQL key.
        if rows.len() != 2
            || rows.iter().any(|r| {
                r.event_json.is_empty()
                    || r.event_json.len() > crate::socket::event::MAX_EVENT_BYTES
                    || r.created_at > i64::MAX as u64
                    || *r.event_id == [0; 32]
            })
            || rows[0].relay_list_hash != rows[1].relay_list_hash
        {
            return Err(LedgerError::ContextMismatch);
        }
        self.check_durable()?;
        Ok(NoticeQueueWrite(self.protocol_read(|ledger| {
            ledger.notice_queue_prepared(header, rows)
        })?))
    }
    fn notice_queue_prepared(
        &self,
        header: Id,
        rows: &[OutboxRow<'_>],
    ) -> Result<Prepared<Change>, LedgerError> {
        let notice = self
            .tally_supply()?
            .notices
            .get(&header)
            .cloned()
            .ok_or(LedgerError::ContextMismatch)?;
        if !notice.valid(header) {
            return Err(LedgerError::ContextMismatch);
        }
        let scope = NoticeScope {
            header,
            activation: notice.activation.event(),
            retirement: notice.retirement.event(),
            routes: *rows[0].relay_list_hash,
        };
        scope.validate().map_err(binding)?;
        self.require_disk_space(Charge::default(), 0)?;
        let filled:usize=self.store.connection.query_row("SELECT COUNT(*) FROM tally_notice_items i JOIN tally_notice_events e ON e.slot=i.slot WHERE i.header=?1 AND (e.accepted=1 OR EXISTS(SELECT 1 FROM outbox o WHERE o.event_id=e.event AND o.event_json=e.body AND o.relay_list_hash=e.relay_hash))",[header.as_slice()],|r|r.get(0))?;
        let mut growth = 0u64;
        let mut wraps = Vec::with_capacity(2);
        let mut request = Vec::new();
        request.extend(header);
        request.extend(scope.routes);
        for (checkpoint, input) in scope.proofs().into_iter().zip(rows) {
            let slot = slot(checkpoint, scope.routes);
            let held=self.store.connection.query_row("SELECT checkpoint,event,length(body),body,relay_hash,accepted FROM tally_notice_events WHERE slot=?1",[slot.as_slice()],|r| {
                let len:usize=r.get(2)?;
                if len==0 || len>crate::socket::event::MAX_EVENT_BYTES {return Err(rusqlite::Error::InvalidQuery);}
                Ok((r.get::<_,Vec<u8>>(0)?,r.get::<_,Vec<u8>>(1)?,r.get::<_,Vec<u8>>(3)?,r.get::<_,Vec<u8>>(4)?,r.get::<_,bool>(5)?))
            }).optional()?;
            let new_event = held.is_none();
            let (event, body, accepted) = match held {
                Some((p, e, b, r, a)) => {
                    if id(p)? != checkpoint || id(r)? != scope.routes {
                        return Err(LedgerError::ContextMismatch);
                    }
                    (id(e)?, b, a)
                }
                None => {
                    growth += 2 * input.event_json.len() as u64 + 8192;
                    (*input.event_id, input.event_json.to_vec(), false)
                }
            };
            if event == [0; 32] || wraps.iter().any(|w: &Wrap| w.event == event) {
                return Err(LedgerError::ContextMismatch);
            }
            let old=self.store.connection.query_row("SELECT txid,length(event_json),event_json,relay_list_hash FROM outbox WHERE event_id=?1",[event.as_slice()],|r| {
                let len:usize=r.get(1)?;
                if len==0 || len>crate::socket::event::MAX_EVENT_BYTES {return Err(rusqlite::Error::InvalidQuery);}
                Ok((r.get::<_,Option<Vec<u8>>>(0)?,r.get::<_,Vec<u8>>(2)?,r.get::<_,Vec<u8>>(3)?))
            }).optional()?;
            if let Some((txid, b, r)) = &old {
                if txid.is_some() || b != &body || r.as_slice() != scope.routes.as_slice() {
                    return Err(LedgerError::ContextMismatch);
                }
            }
            request.extend(checkpoint);
            request.extend(input.event_id);
            request.extend(tagged(
                b"Roundtable/Tally/projection/notice-input",
                input.event_json,
            ));
            request.extend(input.created_at.to_be_bytes());
            wraps.push(Wrap {
                checkpoint,
                slot,
                event,
                body,
                accepted,
                new_event,
                new_outbox: !accepted && old.is_none(),
                created_at: input.created_at,
            });
        }
        let unreserved = growth.saturating_sub(if filled == 2 { 0 } else { NOTICE_SQL });
        if unreserved > 0 {
            self.preflight_optional_sql(unreserved)?;
        }
        let tracked = wraps
            .iter()
            .map(|w| row(Table::Outbox, w.event))
            .collect::<Vec<_>>();
        let before = self.projection_rows(Scope::Notice(scope), &tracked)?;
        let mut after = before.clone();
        for w in &wraps {
            after
                .replace(
                    row(Table::NoticeEvent, w.slot),
                    Some(
                        Value::notice_event(
                            w.checkpoint,
                            w.event,
                            &w.body,
                            scope.routes,
                            w.accepted,
                        )
                        .map_err(binding)?,
                    ),
                )
                .map_err(binding)?;
            after
                .replace(
                    row(Table::NoticeItem, w.checkpoint),
                    Some(Value::notice_item(header, w.slot)),
                )
                .map_err(binding)?;
            if w.new_outbox {
                after
                    .replace(
                        row(Table::Outbox, w.event),
                        Some(
                            Value::outbox(OutboxValue {
                                txid: None,
                                body: &w.body,
                                routes: scope.routes,
                                relay_ok_mask: 0,
                                size_class: w.body.len() as u64,
                                created_at: w.created_at,
                                remints: 0,
                            })
                            .map_err(binding)?,
                        ),
                    )
                    .map_err(binding)?;
            }
        }
        let (outcome, mutation) = if before.digest() == after.digest() {
            (Intake::Duplicate, Mutation::NoChange)
        } else {
            (Intake::Added, Mutation::Transaction)
        };
        let plan = Plan::new(&request, &before, &after, outcome, mutation).map_err(binding)?;
        Ok(Prepared {
            change: Change { scope, wraps },
            expected: after,
            plan,
        })
    }
    pub(crate) fn complete_tally_notice_queue_report(
        &mut self,
        write: NoticeQueueWrite,
    ) -> ProjectionReport {
        let prepared = match write.0.into_current(self) {
            Ok(p) => p,
            Err(e) => return ProjectionReport::not_invoked(e),
        };
        self.complete_projection(prepared,|tx,change| {
            for w in change.wraps {
                if w.new_event {
                    tx.execute("INSERT INTO tally_notice_events(slot,checkpoint,event,body,relay_hash,accepted) VALUES(?1,?2,?3,?4,?5,0)",params![w.slot.as_slice(),w.checkpoint.as_slice(),w.event.as_slice(),w.body,change.scope.routes.as_slice()]).map_err(|_|LedgerError::Io)?;
                }
                tx.execute("INSERT INTO tally_notice_items(header,checkpoint,slot) VALUES(?1,?2,?3) ON CONFLICT(header,checkpoint) DO UPDATE SET slot=excluded.slot",params![change.scope.header.as_slice(),w.checkpoint.as_slice(),w.slot.as_slice()]).map_err(|_|LedgerError::Io)?;
                if w.new_outbox {
                    tx.execute("INSERT INTO outbox(event_id,txid,event_json,relay_list_hash,size_class,created_at) VALUES(?1,NULL,?2,?3,?4,?5)",params![w.event.as_slice(),w.body,change.scope.routes.as_slice(),w.body.len(),w.created_at]).map_err(|_|LedgerError::Io)?;
                }
            }
            Ok(())
        })
    }
    /// Test convenience wrapper over the same candidate and exact transaction.
    /// Production queueing uses the original receive execution and its receipts.
    #[cfg(test)]
    pub(crate) fn enqueue_tally_notice(
        &mut self,
        header: Id,
        rows: &[OutboxRow<'_>],
    ) -> Result<Vec<(Id, Vec<u8>)>, LedgerError> {
        let work = self.prepare_tally_notice_queue(header, rows)?;
        let outgoing = work.outgoing(self)?;
        self.complete_tally_notice_queue_report(work)
            .into_result()?;
        #[cfg(any(test, feature = "test-support"))]
        crate::table::cut::Cut::TallyNoticeQueued.reached();
        Ok(outgoing)
    }
}
