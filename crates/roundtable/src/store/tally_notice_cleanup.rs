//! One exact disposable SQL cleanup unit. Protected journal facts are never
//! deleted here, and proof-file reclamation remains a separate native effect.
use super::*;
use crate::store::orderings::{
    projection_task,
    protocol_read::Read,
    tally_projection_store::{NoticeCleanupScope, Prepared, Scope},
    ProjectionFlight, ProjectionReadback, ProjectionReport, ProjectionTask,
};
use roundtable_core::{
    runtime::{identity::ProjectionKey, time::Deadline},
    store::{
        tally_evidence::Intake,
        tally_projection::{Mutation, Plan},
    },
};

/// Original-opening, revision-bound cleanup of two header links or one orphan
/// slot and its outbox/at most eight attempts. This never grants live authority.
pub struct NoticeCleanupWrite(Read<Prepared<NoticeCleanupScope>>);
impl NoticeCleanupWrite {
    /// Read the exact plan on the original serialized storage owner.
    pub fn plan(&self, ledger: &Ledger) -> Result<Plan, LedgerError> {
        Ok(self.0.current(ledger)?.plan)
    }
    /// Retain the exact deletion postcondition before invoking any SQL.
    pub fn bind(
        self,
        ledger: &Ledger,
        key: ProjectionKey,
        deadline: Deadline,
    ) -> Result<(ProjectionTask, ProjectionFlight), LedgerError> {
        let readback =
            ProjectionReadback::prepared(self.0.current(ledger)?, ledger.history_identity(), key)?;
        Ok(projection_task::bind(
            projection_task::Write::NoticeCleanup(self),
            readback,
            deadline,
        ))
    }
}
impl Ledger {
    pub(crate) fn next_tally_notice_cleanup(
        &self,
    ) -> Result<Option<NoticeCleanupScope>, LedgerError> {
        // The protected set is capped by the existing supply invariant. SQL
        // selects only one obsolete header; no unbounded row vector escapes.
        let pending = self.with_journal_index(|i| {
            Ok(i.tally_supply.notices.keys().copied().collect::<Vec<_>>())
        })?;
        if pending.len() > crate::store::tally_supply::MAX_OBLIGATIONS {
            return Err(LedgerError::Capacity);
        }
        let exclusions = vec!["?"; pending.len()].join(",");
        let sql = if pending.is_empty() {
            "SELECT header FROM tally_notice_items ORDER BY header LIMIT 1".to_owned()
        } else {
            format!("SELECT header FROM tally_notice_items WHERE header NOT IN ({exclusions}) ORDER BY header LIMIT 1")
        };
        let header = self
            .store
            .connection
            .query_row(
                &sql,
                rusqlite::params_from_iter(pending.iter().map(|id| id.as_slice())),
                |r| r.get::<_, Vec<u8>>(0),
            )
            .optional()?;
        if let Some(header) = header {
            return Ok(Some(NoticeCleanupScope::Header {
                header: header
                    .try_into()
                    .map_err(|_| LedgerError::ContextMismatch)?,
            }));
        }
        let orphan=self.store.connection.query_row("SELECT slot,event FROM tally_notice_events e WHERE NOT EXISTS(SELECT 1 FROM tally_notice_items i WHERE i.slot=e.slot) ORDER BY slot LIMIT 1",[],|r| Ok((r.get::<_,Vec<u8>>(0)?,r.get::<_,Vec<u8>>(1)?))).optional()?;
        orphan
            .map(|(slot, event)| {
                Ok(NoticeCleanupScope::Slot {
                    slot: slot.try_into().map_err(|_| LedgerError::ContextMismatch)?,
                    event: event.try_into().map_err(|_| LedgerError::ContextMismatch)?,
                })
            })
            .transpose()
    }
    pub(crate) fn prepare_tally_notice_cleanup(
        &self,
        target: NoticeCleanupScope,
    ) -> Result<NoticeCleanupWrite, LedgerError> {
        target
            .validate()
            .map_err(|_| LedgerError::ContextMismatch)?;
        self.check_durable()?;
        Ok(NoticeCleanupWrite(self.protocol_read(|ledger| {
            match target {
                NoticeCleanupScope::Header {header} => {
                    if ledger.with_journal_index(|i| Ok(i.tally_supply.notices.contains_key(&header)))? {
                        return Err(LedgerError::ContextMismatch);
                    }
                }
                NoticeCleanupScope::Slot {slot,event} => {
                    // A caller cannot use an absent slot to delete an arbitrary
                    // outbox event. The exact retained notice event must exist.
                    let valid:bool=ledger.store.connection.query_row("SELECT EXISTS(SELECT 1 FROM tally_notice_events e WHERE e.slot=?1 AND e.event=?2 AND NOT EXISTS(SELECT 1 FROM outbox o WHERE o.event_id=e.event AND (o.txid IS NOT NULL OR o.event_json<>e.body OR o.relay_list_hash<>e.relay_hash)))",params![slot.as_slice(),event.as_slice()],|r|r.get(0)).map_err(|_|LedgerError::Io)?;
                    if !valid { return Err(LedgerError::ContextMismatch); }
                }
            }
            let before=ledger.projection_rows(Scope::NoticeCleanup(target),&[])?;
            let mut after=before.clone();
            for key in before.keys() { after.replace(key,None).map_err(|_|LedgerError::ContextMismatch)?; }
            let mutation=if before.digest()==after.digest() { Mutation::NoChange } else { Mutation::Transaction };
            let mut request=b"notice-cleanup".to_vec();request.extend(Scope::NoticeCleanup(target).id().map_err(|_|LedgerError::ContextMismatch)?);
            let plan=Plan::new(&request,&before,&after,Intake::Duplicate,mutation).map_err(|_|LedgerError::ContextMismatch)?;
            Ok(Prepared {change:target,expected:after,plan})
        })?))
    }
    pub(crate) fn complete_tally_notice_cleanup_report(
        &mut self,
        write: NoticeCleanupWrite,
    ) -> ProjectionReport {
        let prepared = match write.0.into_current(self) {
            Ok(p) => p,
            Err(e) => return ProjectionReport::not_invoked(e),
        };
        self.complete_projection(prepared, |tx, target| {
            match target {
                NoticeCleanupScope::Header { header } => {
                    tx.execute(
                        "DELETE FROM tally_notice_items WHERE header=?1",
                        [header.as_slice()],
                    )
                    .map_err(|_| LedgerError::Io)?;
                }
                NoticeCleanupScope::Slot { slot, event } => {
                    tx.execute(
                        "DELETE FROM outbox_attempts WHERE event_id=?1",
                        [event.as_slice()],
                    )
                    .map_err(|_| LedgerError::Io)?;
                    tx.execute("DELETE FROM outbox WHERE event_id=?1", [event.as_slice()])
                        .map_err(|_| LedgerError::Io)?;
                    tx.execute(
                        "DELETE FROM tally_notice_events WHERE slot=?1 AND event=?2",
                        params![slot.as_slice(), event.as_slice()],
                    )
                    .map_err(|_| LedgerError::Io)?;
                }
            }
            Ok(())
        })
    }
}
