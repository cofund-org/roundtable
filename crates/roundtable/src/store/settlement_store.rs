//! S17 settlement: the protected record, the physical cleanup that follows it,
//! and the read side of the history it leaves.
//!
//! Order, each step idempotent until the next is durable:
//!   1. `Settled` journal record: every charge returns, the payment's files
//!      leave the protected index, and the txid is refused from here on.
//!   2. unlink the payment's files (captured in memory; after a restart the
//!      open-time sweep of unnamed files already did this);
//!   3. one SQL transaction deleting every row keyed by the txid;
//!   4. `Cleaned` journal record: nothing is left to redo.
//!
//! Steps 2–4 run one payment per maintenance turn.
use super::*;
use crate::store::{
    proposal_journal::Record as Journal,
    settlement::{self, History, Outcome},
};
use rusqlite::params;

/// Every table that holds per-payment rows, in foreign-key order. `{t}` is
/// `?1` for one payment, or a sub-select of settled txids for the open sweep.
/// Nonce windows (keyed by window, their outbox rows have no txid), the
/// bounded outer-id cache, cursors and table-wide tables are not listed.
const DELETE_TEMPLATES: &[&str] = &[
    // Peer SQL charges of this payment: fixed-inbox slots, and control
    // carriers retained as an artifact or an inbox part.
    "DELETE FROM peer_sql_charges WHERE id IN (SELECT slot FROM fixed_inbox_slots WHERE txid IN ({t}))",
    "DELETE FROM peer_sql_charges WHERE id IN (SELECT p.logical FROM fixed_inbox_parts p JOIN fixed_inbox_slots s ON s.slot=p.slot WHERE s.txid IN ({t}))",
    "DELETE FROM peer_sql_charges WHERE id IN (SELECT logical_id FROM retained_artifacts WHERE txid IN ({t}))",
    "DELETE FROM peer_sql_charges WHERE id IN (SELECT logical_id FROM proposal_control_artifacts WHERE txid IN ({t}))",
    // Fixed inbox: parts go by ON DELETE CASCADE. Offers have a zero txid.
    "DELETE FROM fixed_inbox_slots WHERE txid IN ({t})",
    "DELETE FROM tally_delivery_receipts WHERE txid IN ({t})",
    // Delivery receipts keyed by the payment's own retained originals.
    "DELETE FROM signing_message_receipts WHERE logical IN (SELECT logical_id FROM retained_artifacts WHERE txid IN ({t}))",
    "DELETE FROM musig2_delivery WHERE logical IN (SELECT logical_id FROM retained_artifacts WHERE txid IN ({t})) OR event IN (SELECT event_id FROM outbox WHERE txid IN ({t}))",
    // Children of retained_artifacts.
    "DELETE FROM maintenance_relay_gates WHERE logical_id IN (SELECT logical_id FROM retained_artifacts WHERE txid IN ({t}))",
    "DELETE FROM maintenance_generations WHERE logical_id IN (SELECT logical_id FROM retained_artifacts WHERE txid IN ({t}))",
    "DELETE FROM proposal_comments WHERE txid IN ({t})",
    "DELETE FROM proposal_control_artifacts WHERE txid IN ({t})",
    "DELETE FROM retained_artifacts WHERE txid IN ({t})",
    // Outgoing obligations; their attempts go by ON DELETE CASCADE.
    "DELETE FROM proposal_publications WHERE txid IN ({t})",
    "DELETE FROM local_delivery_consumption WHERE txid IN ({t})",
    "DELETE FROM outbox WHERE txid IN ({t})",
    // Local promise and admission receipts (their journal state is gone).
    "DELETE FROM local_action_sql_applications WHERE txid IN ({t})",
    "DELETE FROM admission_receipts WHERE txid IN ({t})",
    // Advisory status and last-attempt projections.
    "DELETE FROM musig2_status WHERE txid IN ({t})",
    "DELETE FROM proposal_broadcast_state WHERE txid IN ({t})",
    // Lifecycle projections; the reduced lifecycle already dropped them.
    "DELETE FROM proposal_decline_delivery WHERE txid IN ({t})",
    "DELETE FROM proposal_declines WHERE txid IN ({t})",
    "DELETE FROM proposal_notices WHERE txid IN ({t})",
    "DELETE FROM proposal_orphans WHERE txid IN ({t})",
    "DELETE FROM proposal_inputs WHERE txid IN ({t})",
    "DELETE FROM proposal_state WHERE txid IN ({t})",
    "DELETE FROM motions WHERE txid IN ({t})",
    // Connection-local projections of the journal.
    "DELETE FROM temp.journal_musig2 WHERE txid IN ({t})",
    "DELETE FROM temp.journal_authorizations WHERE txid IN ({t})",
];

fn delete_statements(target: &str) -> impl Iterator<Item = String> + '_ {
    DELETE_TEMPLATES
        .iter()
        .map(move |template| template.replace("{t}", target))
}

fn truncate_memo(mut memo: String) -> String {
    if memo.len() > settlement::MAX_MEMO_BYTES {
        let mut end = settlement::MAX_MEMO_BYTES;
        while !memo.is_char_boundary(end) {
            end -= 1;
        }
        memo.truncate(end);
    }
    memo
}

impl Ledger {
    /// Whether `txid` is settled history.
    pub(crate) fn is_settled(&self, txid: &Txid) -> Result<bool, LedgerError> {
        self.with_journal_index(|index| Ok(index.settlement.is_settled(&txid.to_byte_array())))
    }

    /// The history a settled payment left, if it settled.
    ///
    /// # Errors
    /// If the protected journal cannot be read.
    pub fn settled_payment(
        &self,
        txid: &Txid,
    ) -> Result<Option<crate::store::proposals::SettledPayment>, LedgerError> {
        self.with_journal_index(|index| {
            Ok(index
                .settlement
                .history(&txid.to_byte_array())
                .map(|history| {
                    crate::store::proposals::SettledPayment::from_history(*txid, history)
                }))
        })
    }

    /// How many payments this device has reduced to history.
    #[cfg(test)]
    pub(crate) fn settled_count(&self) -> Result<usize, LedgerError> {
        self.with_journal_index(|index| Ok(index.settlement.len()))
    }

    /// Settle `txid`: a fresh chain observation showed `spender` (this payment
    /// itself, or a conflicting one) spending one of its inputs at release
    /// depth. `Ok(false)` means not yet: an unfinished admission or a live
    /// signer execution still owes work, and a later observation retries.
    pub(crate) fn settle_payment(
        &mut self,
        txid: &Txid,
        spender: Txid,
        my_slot: u8,
        now: u64,
    ) -> Result<bool, LedgerError> {
        self.check_durable()?;
        let key = txid.to_byte_array();
        let (eligible, files) = self.with_journal_index(|index| {
            Ok((
                index.settlement_eligible(&key),
                index.settlement_files(&key),
            ))
        })?;
        if !eligible {
            return Ok(false);
        }
        let history = self.settlement_history(txid, spender, my_slot, now)?;
        let record = Journal::Settlement(settlement::Record::Settled { txid: key, history });
        self.reserve_journal_records(std::slice::from_ref(&record))?;
        self.append_journal_payload(&record.encode().ok_or(LedgerError::Capacity)?)?;
        #[cfg(any(test, feature = "test-support"))]
        crate::table::cut::Cut::SettlementRecorded.reached();
        if self
            .store
            .connection
            .execute(
                "INSERT INTO temp.journal_settled(txid) VALUES(?1)",
                [key.as_slice()],
            )
            .is_err()
        {
            self.require_reopen();
            return Err(LedgerError::ReopenRequired);
        }
        self.settlement_files.insert(key, files);
        self.fixed_public_recovery.remove(txid);
        self.musig2_chain.borrow_mut().remove(txid);
        self.approved_headers.remove(txid);
        Ok(true)
    }

    /// The history, from the protected index (authoritative facts) and the
    /// SQL projection (display facts), read while every row still exists.
    fn settlement_history(
        &self,
        txid: &Txid,
        spender: Txid,
        my_slot: u8,
        now: u64,
    ) -> Result<History, LedgerError> {
        let key = txid.to_byte_array();
        let (display, lifecycle, approved_here) = self.with_journal_index(|index| {
            Ok((
                index
                    .fixed_acts
                    .payments
                    .payments
                    .get(&key)
                    .map(|p| p.display.clone()),
                index.lifecycle.proposal(&key).cloned(),
                index.authorization(txid).is_some_and(|a| !a.recovered),
            ))
        })?;
        type Row = (
            u64,
            Option<i64>,
            Option<String>,
            Option<String>,
            Option<i64>,
            Option<i64>,
            Option<i64>,
        );
        let row: Option<Row> = self
            .store
            .connection
            .query_row(
                "SELECT s.sequence,s.amount_sat,s.recipient,m.memo,m.proposer_slot,m.broadcast_attempted_at,
                        (SELECT MIN(a.retained_at) FROM retained_artifacts a WHERE a.txid=s.txid)
                   FROM proposal_state s LEFT JOIN motions m ON m.txid=s.txid WHERE s.txid=?1",
                [key.as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
            )
            .optional()?;
        let (sequence, amount_sat, recipient, sql_memo, sql_proposer, sql_broadcast, first_seen_at) =
            row.unwrap_or((0, None, None, None, None, None, None));
        // Seats this device verified as committing: accepted approvals and
        // manifests in the fixed inbox, the proposer, and this seat.
        let mut approvers = {
            let mut query = self
                .store
                .connection
                .prepare("SELECT DISTINCT author FROM fixed_inbox_slots WHERE txid=?1 AND kind IN (1,2) AND state=1 LIMIT 20")?;
            let seats = query
                .query_map([key.as_slice()], |r| r.get::<_, u8>(0))?
                .collect::<Result<Vec<_>, _>>()?;
            seats
                .into_iter()
                .filter(|seat| *seat < 20)
                .fold(0u32, |mask, seat| mask | (1 << seat))
        };
        let proposer = display
            .as_ref()
            .map(|d| d.proposer)
            .or_else(|| sql_proposer.and_then(|seat| u8::try_from(seat).ok()))
            .filter(|seat| *seat < 20);
        if let Some(seat) = proposer {
            approvers |= 1 << seat;
        }
        if approved_here && my_slot < 20 {
            approvers |= 1 << my_slot;
        }
        let decliners = lifecycle
            .as_ref()
            .map(|p| {
                p.declines
                    .keys()
                    .filter(|slot| **slot < 20)
                    .fold(0u32, |mask, slot| mask | (1 << slot))
            })
            .unwrap_or(0);
        let outcome = if spender == *txid {
            Outcome::Completed
        } else if lifecycle.as_ref().is_some_and(|p| p.closed_declines) {
            Outcome::ClosedThenSpent
        } else {
            Outcome::Conflicted
        };
        Ok(History {
            outcome,
            spender: (spender != *txid).then(|| spender.to_byte_array()),
            proposer,
            approvers,
            decliners,
            approved_here,
            memo: truncate_memo(display.map(|d| d.memo).or(sql_memo).unwrap_or_default()),
            amount_sat: amount_sat.and_then(|amount| u64::try_from(amount).ok()),
            recipient: recipient
                .filter(|r| !r.is_empty() && r.len() <= settlement::MAX_RECIPIENT_BYTES),
            first_seen_sequence: sequence,
            first_seen_at: first_seen_at.and_then(|at| u64::try_from(at).ok()),
            broadcast_at: lifecycle
                .as_ref()
                .and_then(|p| p.broadcast_attempted_at)
                .or_else(|| sql_broadcast.and_then(|at| u64::try_from(at).ok())),
            settled_at: now.max(1),
        })
    }

    /// One pending settled payment's physical cleanup per call. Returns the
    /// outbox event ids the caller must retire from its courier.
    pub(crate) fn maintain_settlement(&mut self) -> Result<Vec<[u8; 32]>, LedgerError> {
        self.check_durable()?;
        let Some(txid) =
            self.with_journal_index(|index| Ok(index.settlement.pending_cleanup.first().copied()))?
        else {
            return Ok(Vec::new());
        };
        self.clean_settled(txid)
    }

    /// The physical cleanup of one settled payment: files, rows, receipt.
    /// Normally run right after the settlement, in the same chain pass.
    pub(crate) fn clean_settled(&mut self, txid: [u8; 32]) -> Result<Vec<[u8; 32]>, LedgerError> {
        self.check_durable()?;
        if !self.with_journal_index(|index| Ok(index.settlement.pending_cleanup.contains(&txid)))? {
            return Ok(Vec::new());
        }
        if let Some(files) = self.settlement_files.get(&txid).cloned() {
            if !files.is_empty()
                && crate::os::fs::exists(&self.signing_path).map_err(|_| LedgerError::Io)?
            {
                let removed = (|| -> Result<(), LedgerError> {
                    let blobs = self.signing_blobs(false)?;
                    for reference in &files.refs {
                        blobs.unlink_retired(reference)?;
                    }
                    for owner in &files.owners {
                        blobs.remove_slots(*owner)?;
                    }
                    Ok(())
                })();
                if removed.is_err() {
                    // Ambiguous filesystem state: reopen, whose sweep of
                    // unnamed files finishes the job.
                    self.require_reopen();
                    return Err(LedgerError::ReopenRequired);
                }
            }
            self.settlement_files.remove(&txid);
        }
        #[cfg(any(test, feature = "test-support"))]
        crate::table::cut::Cut::SettlementFilesRemoved.reached();
        let events = self.transaction(|tx| {
            let events = {
                let mut query = tx
                    .prepare("SELECT event_id FROM outbox WHERE txid=?1")?;
                let rows = query
                    .query_map([txid.as_slice()], |r| r.get::<_, Vec<u8>>(0))?
                    .collect::<Result<Vec<_>, _>>()?;
                rows.into_iter()
                    .map(|id| id.try_into().map_err(|_| LedgerError::Io))
                    .collect::<Result<Vec<[u8; 32]>, _>>()?
            };
            for statement in delete_statements("?1") {
                tx.execute(&statement, params![txid.as_slice()])?;
            }
            tx.execute(
                "DELETE FROM temp.journal_settled WHERE txid=?1",
                [txid.as_slice()],
            )?;
            Ok(events)
        })?;
        #[cfg(any(test, feature = "test-support"))]
        crate::table::cut::Cut::SettlementSqlDeleted.reached();
        let record = Journal::Settlement(settlement::Record::Cleaned { txid });
        self.reserve_journal_records(std::slice::from_ref(&record))?;
        self.append_journal_payload(&record.encode().ok_or(LedgerError::Capacity)?)?;
        #[cfg(any(test, feature = "test-support"))]
        crate::table::cut::Cut::SettlementCleaned.reached();
        Ok(events)
    }

    /// Open: finish at most `limit` interrupted cleanups. Files were already
    /// swept; a full journal defers the rest to maintenance.
    pub(super) fn finish_settlements_at_open(&mut self, limit: usize) -> Result<(), LedgerError> {
        for _ in 0..limit {
            if self.with_journal_index(|index| Ok(index.settlement.pending_cleanup.is_empty()))? {
                break;
            }
            // No courier exists yet; outbox rows are reloaded from SQL later.
            self.maintain_settlement()?;
        }
        Ok(())
    }

    /// Open: delete every settled payment's rows. Covers a crash between the
    /// settlement and its SQL step, and a database restored from before a
    /// cleanup: SQL is a projection and the journal is authoritative.
    pub(super) fn sweep_settled_sql(&mut self) -> Result<(), LedgerError> {
        let settled = self.with_journal_index(|index| Ok(index.settlement.settled()))?;
        if settled.is_empty() {
            return Ok(());
        }
        self.transaction(|tx| {
            tx.execute_batch(
                "CREATE TEMP TABLE IF NOT EXISTS settled_sweep(txid BLOB PRIMARY KEY NOT NULL) WITHOUT ROWID;
                 DELETE FROM temp.settled_sweep;",
            )?;
            {
                let mut insert = tx
                    .prepare("INSERT INTO temp.settled_sweep(txid) VALUES(?1)")?;
                for txid in settled.keys() {
                    insert.execute([txid.as_slice()])?;
                }
            }
            for statement in delete_statements("SELECT txid FROM temp.settled_sweep") {
                tx.execute(&statement, [])?;
            }
            tx.execute("DELETE FROM temp.settled_sweep", [])?;
            Ok(())
        })
    }
}
