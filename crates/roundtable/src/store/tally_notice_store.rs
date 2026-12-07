//! Ordinary-table delivery backed by protected activation/omission proof pairs.
//! SQL can be rebuilt; it can never retire or reactivate a secret nonce.
use super::*;
use crate::motion::tally_codec::Id;
use crate::store::{
    resource_budget::Charge,
    signing_blobs::Kind,
    tally_supply::{Record, NOTICE_SQL},
};
use rusqlite::params;
#[path = "tally_notice_acceptance.rs"]
mod acceptance;
pub(crate) use acceptance::NoticeAcceptanceFlight;
#[path = "tally_notice_queue.rs"]
mod queue;
pub use queue::NoticeQueueWrite;
#[path = "tally_notice_cleanup.rs"]
mod cleanup;
pub use cleanup::NoticeCleanupWrite;

pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS tally_notice_events (
 slot BLOB PRIMARY KEY CHECK(length(slot)=32), checkpoint BLOB NOT NULL CHECK(length(checkpoint)=32),
 event BLOB UNIQUE NOT NULL CHECK(length(event)=32), body BLOB NOT NULL,
 relay_hash BLOB NOT NULL CHECK(length(relay_hash)=32), accepted INTEGER NOT NULL CHECK(accepted IN (0,1))
) STRICT;
CREATE TABLE IF NOT EXISTS tally_notice_items (
 header BLOB NOT NULL CHECK(length(header)=32), checkpoint BLOB NOT NULL CHECK(length(checkpoint)=32),
 slot BLOB NOT NULL CHECK(length(slot)=32), PRIMARY KEY(header,checkpoint)
) STRICT;
";
use roundtable_core::store::tally_projection::notice_slot as slot;
impl Ledger {
    pub(crate) fn tally_notice_capacity(&self) -> Result<(), LedgerError> {
        self.preflight_local_resources(
            self.local_resource_members()?,
            Charge {
                journal_bytes: crate::store::tally_supply::NOTICE_JOURNAL as u64,
                sql_bytes: NOTICE_SQL,
                blob_bytes: Kind::TallyCheckpoint.limit() as u64 + 4096,
                blob_files: 1,
            },
        )
    }
    pub(super) fn tally_notice_sql_future(&self) -> Result<u64, LedgerError> {
        let promises = self.with_journal_index(|i| Ok(i.tally_supply.promises()))?;
        let mut future = 0;
        for header in promises {
            // Two retained events (also after ACK) fill the public obligation.
            // Losing SQL restores the reservation, never an accepted receipt.
            let count:usize=self.store.connection.query_row(
                "SELECT COUNT(*) FROM tally_notice_items i JOIN tally_notice_events e ON e.slot=i.slot WHERE i.header=?1 AND (e.accepted=1 OR EXISTS(SELECT 1 FROM outbox o WHERE o.event_id=e.event AND o.event_json=e.body AND o.relay_list_hash=e.relay_hash))",
                [header.as_slice()],|r|r.get(0))?;
            if count != 2 {
                future += NOTICE_SQL;
            }
        }
        Ok(future)
    }
    pub(super) fn tally_notice_blob_future(&self) -> Result<Charge, LedgerError> {
        let pending = self.with_journal_index(|i| {
            Ok(i.tally_supply
                .promises()
                .iter()
                .filter(|id| !i.tally_supply.notices.contains_key(*id))
                .count())
        })? as u64;
        Ok(Charge {
            blob_bytes: pending * (Kind::TallyCheckpoint.limit() as u64 + 4096),
            blob_files: pending,
            ..Charge::default()
        })
    }
    pub(crate) fn tally_notice_accepted(
        &self,
        header: Id,
        routes: Id,
    ) -> Result<bool, LedgerError> {
        let supply = self.tally_supply()?;
        let n = supply
            .notices
            .get(&header)
            .ok_or(LedgerError::ContextMismatch)?;
        for proof in [n.activation.event(), n.retirement.event()] {
            let accepted:bool=self.store.connection.query_row(
                "SELECT EXISTS(SELECT 1 FROM tally_notice_items i JOIN tally_notice_events e ON e.slot=i.slot WHERE i.header=?1 AND i.checkpoint=?2 AND e.slot=?3 AND e.accepted=1)",
                params![header.as_slice(),proof.as_slice(),slot(proof,routes).as_slice()],|r|r.get(0))?;
            if !accepted {
                return Ok(false);
            }
        }
        Ok(true)
    }
    #[cfg(test)]
    pub(crate) fn finish_tally_notice(
        &mut self,
        header: Id,
        routes: Id,
    ) -> Result<(), LedgerError> {
        self.prepare_tally_notice_acceptance(header, routes)?
            .complete(self)
    }
    /// A protected receipt precedes SQL cleanup. Replay may repeat the cleanup
    /// but never invent another notice or resurrect its old private resources.
    #[cfg(test)]
    pub(crate) fn cleanup_tally_notices(&mut self) -> Result<(), LedgerError> {
        // Legacy completion adoption still drains synchronously. Each write is
        // now a separate exact bounded candidate; receive turns use only one.
        // Never allow a malformed SQL backlog to create an endless drain.
        for _ in 0..crate::store::tally_supply::MAX_OBLIGATIONS * 3 {
            let Some(target) = self.next_tally_notice_cleanup()? else {
                return Ok(());
            };
            let write = self.prepare_tally_notice_cleanup(target)?;
            self.complete_tally_notice_cleanup_report(write)
                .into_result()?;
        }
        if self.next_tally_notice_cleanup()?.is_none() {
            Ok(())
        } else {
            Err(LedgerError::Capacity)
        }
    }
}

impl Ledger {
    pub(crate) fn tally_notice_send_allowed(&self, event: &Id) -> Result<bool, LedgerError> {
        let refs = {
            let mut q=self.store.connection.prepare("SELECT i.header,i.checkpoint FROM tally_notice_items i JOIN tally_notice_events e ON e.slot=i.slot WHERE e.event=?1 AND e.accepted=0")?;
            let items = q
                .query_map([event.as_slice()], |r| {
                    Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
                })?;
            items
                .collect::<Result<Vec<_>, _>>()?
        };
        // Most rows (payments, nonce offers) have no notice: answer without
        // reading the journal index.
        if refs.is_empty() {
            return Ok(false);
        }
        self.with_journal_index(|index| {
            for (h, p) in refs {
                let h: Id = h.try_into().map_err(|_| LedgerError::ContextMismatch)?;
                let p: Id = p.try_into().map_err(|_| LedgerError::ContextMismatch)?;
                if index
                    .tally_supply
                    .notices
                    .get(&h)
                    .is_some_and(|n| n.activation.event() == p || n.retirement.event() == p)
                {
                    return Ok(true);
                }
            }
            Ok(false)
        })
    }
    pub(crate) fn tally_notice_projected(
        &self,
        header: Id,
        routes: Id,
    ) -> Result<bool, LedgerError> {
        let supply = self.tally_supply()?;
        let n = supply
            .notices
            .get(&header)
            .ok_or(LedgerError::ContextMismatch)?;
        for checkpoint in [n.activation.event(), n.retirement.event()] {
            let held:bool=self.store.connection.query_row("SELECT EXISTS(SELECT 1 FROM tally_notice_items i JOIN tally_notice_events e ON e.slot=i.slot WHERE i.header=?1 AND i.checkpoint=?2 AND e.slot=?3 AND (e.accepted=1 OR EXISTS(SELECT 1 FROM outbox o WHERE o.event_id=e.event AND o.event_json=e.body AND o.relay_list_hash=e.relay_hash)))",
                params![header.as_slice(),checkpoint.as_slice(),slot(checkpoint,routes).as_slice()],|r|r.get(0))?;
            if !held {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

impl Ledger {
    /// Every unaccepted notice row, bytes included. The relay loop reads only
    /// due rows (`due_unpaid_outbox`); tests and probes read them all.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn owed_tally_notices(&self) -> Result<Vec<OwedWrap>, LedgerError> {
        self.owed_matching("o.event_id IN (SELECT event FROM tally_notice_events WHERE accepted=0)")
    }
}
